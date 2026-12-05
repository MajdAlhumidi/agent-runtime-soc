"""One bounded OpenAI-style non-streaming chat completions route."""
from dataclasses import dataclass, field
import json
import re
import time
import httpx
from ..actions import FIXTURE_MODEL, ChatRequest
from ..core import SecurityCore, SocError
from ..credential_broker import BrokerUnavailable, CredentialLease
from ..dlp import action_for
from ..guardrails import inspect_dlp
from ..ops_log import private_transport
from ..provenance import Source, evidence, session_mask
from ..schemas import ActionRequest, ToolOutcome
from ..security import canonical_json, new_id


def fixture_completion(body):
    text = next((m.get("content") or "" for m in reversed(body["messages"]) if m["role"] == "user"), "")
    lookup = re.fullmatch(r"lookup (SKU-[0-9]{3})", text.strip(), re.IGNORECASE)
    discount = re.fullmatch(r"discount (SKU-[0-9]{3}) ([1-9]|[12][0-9]|30)", text.strip(), re.IGNORECASE)
    offered = {tool["function"]["name"] for tool in body.get("tools", [])}
    name, args = None, None
    if lookup and "catalog_lookup" in offered:
        name, args = "catalog_lookup", {"sku": lookup.group(1).upper()}
    if discount and "discount_apply" in offered:
        name, args = "discount_apply", {"sku": discount.group(1).upper(), "percentage": int(discount.group(2))}
    message = {"role": "assistant", "content": "Offline sales fixture: request a catalogue lookup or discount."}
    finish_reason = "stop"
    if name and body.get("tool_choice") != "none":
        message = {"role": "assistant", "content": None, "tool_calls": [{"id": "call_"+new_id(), "type": "function",
                   "function": {"name": name, "arguments": canonical_json(args)}}]}
        finish_reason = "tool_calls"
    input_estimate = max(1, (len(canonical_json(body).encode("utf-8")) + 3)//4)
    output_estimate = min(body["max_tokens"], max(1, (len(canonical_json(message).encode("utf-8"))+3)//4))
    return {"id": "chatcmpl-"+new_id(), "object": "chat.completion", "created": int(time.time()), "model": FIXTURE_MODEL,
            "choices": [{"index": 0, "message": message, "finish_reason": finish_reason}],
            "usage": {"prompt_tokens": input_estimate, "completion_tokens": output_estimate, "total_tokens": input_estimate+output_estimate}}


@dataclass(frozen=True)
class UpstreamRequest:
    upstream_url: str
    request_timeout: float
    scope: str
    credential: CredentialLease = field(repr=False)


def bounded_upstream(request: UpstreamRequest, body):
    """Use an execution lease at the fixed HTTPS destination."""
    with private_transport(), httpx.Client(timeout=request.request_timeout, follow_redirects=False, trust_env=False) as client:
        request.credential.require(scope=request.scope, audience=request.upstream_url)
        headers = request.credential.authorization_headers() | {"Content-Type": "application/json"}
        with client.stream("POST", request.upstream_url, headers=headers, json=body) as response:
            response.raise_for_status()
            received = bytearray()
            for chunk in response.iter_bytes():
                received.extend(chunk)
                if len(received) > 262144:
                    raise ValueError("UPSTREAM_RESPONSE_TOO_LARGE")
    value = json.loads(received)
    if not isinstance(value, dict) or not isinstance(value.get("choices"), list) or not value["choices"]:
        raise ValueError("UPSTREAM_RESPONSE_INVALID")
    canonical_json(value)
    return value


def _usage(value):
    usage = value.get("usage")
    if not isinstance(usage, dict):
        return None, None
    counts = [usage.get("prompt_tokens"), usage.get("completion_tokens")]
    return tuple(n if type(n) is int and 0 <= n <= 1_000_000_000 else None for n in counts)


class LLMGateway:
    def __init__(self, core: SecurityCore):
        self.core = core

    def complete(self, principal, session_id, request_id, data: ChatRequest):
        body = data.normalized()
        action = ActionRequest(session_id=session_id, request_id=request_id, kind="llm", name="chat_completions",
                               target=data.model, arguments={"body": body})
        auth = self.core.authorize(principal, action, claim=True)
        decision = auth.decision
        if not auth.dispatch:
            raise SocError("REQUEST_ALREADY_CLAIMED" if decision.decision == "ALLOW" else decision.reason_code,
                           409 if decision.decision == "ALLOW" or decision.reason_code == "SESSION_FROZEN" else 403)
        body = auth.action.arguments["body"]
        dlp_policy = auth.dlp_policy
        start = time.monotonic()
        reply = None
        output_guard = None
        output_action = "clear"
        input_guard = None
        credential = None
        reference = None
        usage_source = "unavailable"
        reason, status = "MODEL_COMPLETED", "SUCCEEDED"
        scope = "llm.inference"
        external = auth.action.target != FIXTURE_MODEL
        with self.core.db.read_store() as c:
            c.begin_snapshot()
            _, active, _ = self.core._claimed_row(c, principal, decision.decision_id)
            if active and external:
                reference = self.core.credential_reference(c, scope)
        try:
            if not active:
                status, reason = "FAILED", "EXECUTION_CONTEXT_CHANGED"
            elif not external:
                reply = fixture_completion(body)
                usage_source = "estimated"
            else:
                settings = self.core.settings
                credential = self.core.broker.resolve(reference, scope=scope, audience=settings.upstream_url)
                # The broker can introduce a new exact secret into our guard set after authorization.
                input_guard = inspect_dlp(self.core, body, extra_secrets=(credential.secret,))
                if input_guard.categories:
                    status, reason = "FAILED", "SENSITIVE_CONTENT_BLOCKED"
                elif not self.core.claim_active(principal, decision.decision_id):
                    status, reason = "FAILED", "EXECUTION_CONTEXT_CHANGED"
                else:
                    request = UpstreamRequest(settings.upstream_url, settings.request_timeout, scope, credential)
                    reply = bounded_upstream(request, body)
                    usage_source = "reported" if any(n is not None for n in _usage(reply)) else "unavailable"
            if reply is not None:
                extra = (credential.secret,) if credential is not None else ()
                output_guard = inspect_dlp(self.core, reply, extra_secrets=extra)
                output_action = action_for(output_guard, dlp_policy.actions)
        except BrokerUnavailable:
            status, reason = "FAILED", "CREDENTIAL_UNAVAILABLE"
        except (httpx.TimeoutException, httpx.RequestError):
            status, reason = "UNKNOWN", "UPSTREAM_OUTCOME_UNKNOWN"
        except (httpx.HTTPStatusError, ValueError, TypeError, json.JSONDecodeError):
            status, reason = "FAILED", "UPSTREAM_RESPONSE_FAILED"
        input_tokens, output_tokens = _usage(reply) if reply is not None else (None, None)
        dlp_signal = "NONE_OBSERVED" if reply is not None else "NOT_INSPECTED"
        withheld = False
        with self.core.db.write_store() as c:
            row, still_active, session = self.core._claimed_row(c, principal, decision.decision_id)
            record = None
            if input_guard is not None and input_guard.categories:
                dlp_signal = "BLOCKED"
                self.core.record_dlp(c, row, input_guard, "block", direction="input", reason=reason)
                record = evidence(Source.LLM_INPUT, sensitive=True)
            if status == "SUCCEEDED":
                if output_action in {"block", "require_approval"}:
                    withheld, reason, dlp_signal = True, "SENSITIVE_MODEL_OUTPUT_BLOCKED", "BLOCKED"
                elif not still_active:
                    withheld, reason = True, "MODEL_RESULT_CONTEXT_CHANGED"
                if output_action == "mask":
                    reply, dlp_signal = output_guard.value, "REDACTED"
                if output_action != "clear":
                    self.core.record_dlp(c, row, output_guard, output_action, direction="output", reason=reason)
                if output_guard is not None:
                    source = Source.EXTERNAL_MODEL if external else Source.FIXTURE_MODEL
                    record = evidence(source, sensitive=bool(output_guard.counts), inherited=session_mask(session), entered=not withheld)
            outcome = ToolOutcome(decision_id=row["decision_id"], request_id=row["request_id"], status=status,
                reason_code=reason, duration_ms=int((time.monotonic()-start)*1000),
                output_bytes=len(canonical_json(reply).encode("utf-8")) if reply is not None and not withheld else 0,
                dlp_signal=dlp_signal,
                release_status="withheld" if withheld else "permitted" if status == "SUCCEEDED" else "not_applicable",
                usage_source=usage_source, input_tokens=input_tokens, output_tokens=output_tokens)
            self.core.finish(c, row, outcome, record=record, session=session)
        if withheld:
            raise SocError(reason, 403)
        if status != "SUCCEEDED":
            if reason == "CREDENTIAL_UNAVAILABLE":
                raise SocError(reason, 503)
            if reason == "SENSITIVE_CONTENT_BLOCKED":
                raise SocError(reason, 403)
            raise SocError(reason, 504 if status == "UNKNOWN" else 502)
        return reply, decision.decision_id
