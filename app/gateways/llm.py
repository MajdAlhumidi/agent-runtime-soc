"""One bounded OpenAI-style non-streaming chat completions route."""
import json
import re
import time
import httpx
from ..actions import ChatRequest
from ..core import SecurityCore, SocError
from ..schemas import ActionRequest, ToolOutcome
from ..security import canonical_json, new_id


FIXTURE_MODEL = "soc-fixture-sales"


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


def bounded_upstream(settings, body):
    """Call only the operator-configured endpoint, with no caller-supplied credentials or URL."""
    headers = {"Authorization": f"Bearer {settings.upstream_key}", "Content-Type": "application/json"}
    with httpx.Client(timeout=settings.request_timeout, follow_redirects=False, trust_env=False) as client:
        with client.stream("POST", settings.upstream_url, headers=headers, json=body) as response:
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
                           409 if decision.decision == "ALLOW" else 403)
        start = time.monotonic()
        reply = None
        usage_source = "unavailable"
        reason, status = "MODEL_COMPLETED", "SUCCEEDED"
        with self.core.db.read() as c:
            _, active = self.core._claimed_row(c, principal, decision.decision_id)
        try:
            if not active:
                status, reason = "FAILED", "EXECUTION_CONTEXT_CHANGED"
            elif data.model == FIXTURE_MODEL:
                reply = fixture_completion(body)
                usage_source = "estimated"
            else:
                reply = bounded_upstream(self.core.settings, body)
                usage_source = "reported" if any(n is not None for n in _usage(reply)) else "unavailable"
        except (httpx.TimeoutException, httpx.RequestError):
            status, reason = "UNKNOWN", "UPSTREAM_OUTCOME_UNKNOWN"
        except (httpx.HTTPStatusError, ValueError, TypeError, json.JSONDecodeError):
            status, reason = "FAILED", "UPSTREAM_RESPONSE_FAILED"
        input_tokens, output_tokens = _usage(reply) if reply is not None else (None, None)
        with self.core.db.write() as c:
            row, _ = self.core._claimed_row(c, principal, decision.decision_id)
            outcome = ToolOutcome(decision_id=row["decision_id"], request_id=row["request_id"], status=status,
                reason_code=reason, duration_ms=int((time.monotonic()-start)*1000),
                output_bytes=len(canonical_json(reply).encode("utf-8")) if reply is not None else 0,
                usage_source=usage_source, input_tokens=input_tokens, output_tokens=output_tokens)
            self.core.finish(c, row, outcome)
        if status != "SUCCEEDED":
            raise SocError(reason, 504 if status == "UNKNOWN" else 502)
        return reply, decision.decision_id
