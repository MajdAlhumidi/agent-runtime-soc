import time
from ..core import SecurityCore, Principal, SocError
from ..schemas import ActionRequest, ToolCall, ToolOutcome, Identifier
from ..security import canonical_json
from ..actions import STORE_CATALOG_LOOKUP
from ..credential_broker import BrokerUnavailable
from ..dlp import Inspection, action_for
from ..guardrails import inspect_dlp
from ..provenance import Source, evidence
from .catalogue import CatalogueError, lookup
from pydantic import TypeAdapter, ValidationError
from ..storage.statements import Statement


class ToolGateway:
    def __init__(self, core: SecurityCore):
        self.core = core

    def call(self, principal: Principal, data: ToolCall):
        try:
            target = TypeAdapter(Identifier).validate_python(data.arguments.get("sku"))
        except ValidationError:
            target = "invalid"
        action = ActionRequest(session_id=data.session_id, request_id=data.request_id,
                               kind="tool", name=data.name, target=target, arguments=data.arguments)
        authorized = self.core.authorize(principal, action, claim=True)
        decision = authorized.decision
        response = {"decision": decision.model_dump(mode="json"), "outcome": None, "result": None}
        if not authorized.dispatch:
            if decision.decision == "ALLOW" and decision.decision_id:
                response["outcome"], response["result"] = self.core.read_outcome(principal, decision.decision_id)
            return response
        action, dlp_policy = authorized.action, authorized.dlp_policy
        if action.name == STORE_CATALOG_LOOKUP:
            return self._call_catalogue(principal, action, dlp_policy, decision.decision_id, response)
        start = time.monotonic()
        try:
            with self.core.db.write_store() as c:
                row, active, session = self.core._claimed_row(c, principal, decision.decision_id)
                result = None
                if not active:
                    status, reason = "FAILED", "EXECUTION_CONTEXT_CHANGED"
                else:
                    result = self._perform(c, row, action.arguments)
                    status, reason = ("SUCCEEDED", "TOOL_COMPLETED") if result is not None else ("FAILED", "ITEM_NOT_FOUND")
                guard = inspect_dlp(self.core, result) if result is not None else None
                result, reason, release, signal = self._protect_result(c, row, result, guard, dlp_policy, reason,
                    blocked_reason="SENSITIVE_TOOL_OUTPUT_BLOCKED")
                outcome = ToolOutcome(decision_id=row["decision_id"], request_id=row["request_id"], status=status,
                    reason_code=reason, duration_ms=int((time.monotonic()-start)*1000),
                    output_bytes=len(canonical_json(result).encode("utf-8")) if result is not None else 0,
                    dlp_signal=signal, release_status=release)
                record = evidence(Source.LOCAL_TOOL, sensitive=bool(guard.counts), entered=release == "permitted") if guard is not None else None
                payload = self.core.finish(c, row, outcome, safe_result=result, record=record, session=session)
            response.update(outcome=payload, result=result)
            response["decision"]["state"] = {"SUCCEEDED":"succeeded", "FAILED":"failed", "UNKNOWN":"unknown"}[status]
            return response
        except TimeoutError:
            # A timeout is not evidence of a successful or failed external action.
            # The local synthetic transaction was rolled back; no automatic redispatch occurs.
            with self.core.db.write_store() as c:
                row, _, session = self.core._claimed_row(c, principal, decision.decision_id)
                outcome = ToolOutcome(decision_id=row["decision_id"], request_id=row["request_id"], status="UNKNOWN",
                    reason_code="TOOL_TIMEOUT", duration_ms=int((time.monotonic()-start)*1000))
                response["outcome"] = self.core.finish(c, row, outcome, session=session)
            response["decision"]["state"] = "unknown"
            return response

    def _call_catalogue(self, principal, action, dlp_policy, decision_id, response):
        # Resolve the credential only for a committed, still-active claim.
        start = time.monotonic()
        scope = "catalogue.read"
        url = self.core.settings.catalogue_url
        with self.core.db.read_store() as c:
            c.begin_snapshot()
            _, active, _ = self.core._claimed_row(c, principal, decision_id)
            reference = self.core.credential_reference(c, scope) if active else None

        result = None
        input_guard, output_guard = None, None
        status, reason = "FAILED", "EXECUTION_CONTEXT_CHANGED"
        if active:
            try:
                credential = self.core.broker.resolve(reference, scope=scope, audience=url)
                if self.core.claim_active(principal, decision_id):
                    sku = action.arguments["sku"]
                    if credential.secret in sku:
                        input_guard = inspect_dlp(self.core, sku, extra_secrets=(credential.secret,))
                        reason = "CATALOGUE_INPUT_BLOCKED"
                    else:
                        result = lookup(url, sku, credential, timeout=self.core.settings.request_timeout)
                        if result is None:
                            reason = "CATALOGUE_NOT_FOUND"
                        else:
                            output_guard = inspect_dlp(self.core, result, extra_secrets=(credential.secret,))
                            status, reason = "SUCCEEDED", "CATALOGUE_LOOKUP_COMPLETED"
            except BrokerUnavailable:
                reason = "CREDENTIAL_UNAVAILABLE"
            except CatalogueError as exc:
                status, reason = exc.status, exc.code
                if exc.blocked:
                    output_guard = Inspection(value=None, counts={"configured_credential": 1})

        with self.core.db.write_store() as c:
            row, still_active, session = self.core._claimed_row(c, principal, decision_id)
            record = None
            result, reason, release, signal = self._protect_result(c, row, result, output_guard, dlp_policy, reason,
                blocked_reason="CATALOGUE_OUTPUT_BLOCKED")
            if input_guard is not None:
                signal = "BLOCKED"
                self.core.record_dlp(c, row, input_guard, "block", direction="input", reason=reason)
                record = evidence(Source.TOOL_INPUT, sensitive=True)
            if release == "permitted" and not still_active:
                result = None
                reason, release = "CATALOGUE_RESULT_CONTEXT_CHANGED", "withheld"
            if output_guard is not None:
                record = evidence(Source.EXTERNAL_TOOL, sensitive=bool(output_guard.counts), entered=release == "permitted")
            outcome = ToolOutcome(decision_id=decision_id, request_id=row["request_id"], status=status, reason_code=reason,
                duration_ms=int((time.monotonic()-start)*1000),
                output_bytes=len(canonical_json(result).encode("utf-8")) if result is not None else 0,
                dlp_signal=signal, release_status=release)
            payload = self.core.finish(c, row, outcome, safe_result=result, record=record, session=session)
        response.update(outcome=payload, result=result)
        response["decision"]["state"] = {"SUCCEEDED":"succeeded", "FAILED":"failed", "UNKNOWN":"unknown"}[status]
        return response

    def _protect_result(self, c, row, result, inspection, policy, reason, *, blocked_reason):
        if inspection is None:
            return result, reason, "not_applicable", "NOT_INSPECTED"
        verdict = action_for(inspection, policy.actions)
        if verdict in {"block", "require_approval"}:
            self.core.record_dlp(c, row, inspection, verdict, direction="output", reason=blocked_reason)
            return None, blocked_reason, "withheld", "BLOCKED"
        if verdict == "mask":
            self.core.record_dlp(c, row, inspection, verdict, direction="output", reason=reason)
            return inspection.value, reason, "permitted", "REDACTED"
        return result, reason, "permitted", "NONE_OBSERVED"

    @staticmethod
    def _perform(c, row, args):
        item = c.run(Statement.CATALOG_ITEM, (args["sku"],)).fetchone()
        if item is None:
            return None
        if row["name"] == "discount_apply":
            c.run(Statement.SET_CATALOG_DISCOUNT, (args["percentage"], args["sku"]))
        elif row["name"] != "catalog_lookup":
            raise SocError("TOOL_NOT_REGISTERED", 403)
        c.run(Statement.INSERT_TOOL_RUN,
                  (row["decision_id"], row["name"], time.time()))
        item = c.run(Statement.CATALOG_ITEM, (args["sku"],)).fetchone()
        return {"sku": item["sku"], "title": item["title"], "price_cents": item["price_cents"],
                "discount_percentage": item["discount_percentage"], "synthetic": True}
