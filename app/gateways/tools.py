import time
from ..core import SecurityCore, Principal, SocError
from ..schemas import ActionRequest, ToolCall, ToolOutcome, Identifier
from ..security import canonical_json
from ..actions import STORE_CATALOG_LOOKUP, TOOL_MODELS
from ..credential_broker import BrokerUnavailable
from ..guardrails import inspect_for_core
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
        if data.name == STORE_CATALOG_LOOKUP:
            return self._call_catalogue(principal, data, decision.decision_id, response)
        start = time.monotonic()
        try:
            with self.core.db.write_store() as c:
                row, active = self.core._claimed_row(c, principal, decision.decision_id)
                result = None
                if not active:
                    status, reason = "FAILED", "EXECUTION_CONTEXT_CHANGED"
                else:
                    args = TOOL_MODELS[data.name].model_validate(data.arguments).model_dump()
                    result = self._perform(c, row, args)
                    status, reason = ("SUCCEEDED", "TOOL_COMPLETED") if result is not None else ("FAILED", "ITEM_NOT_FOUND")
                outcome = ToolOutcome(decision_id=row["decision_id"], request_id=row["request_id"], status=status,
                    reason_code=reason, duration_ms=int((time.monotonic()-start)*1000),
                    output_bytes=len(canonical_json(result).encode("utf-8")) if result is not None else 0,
                    dlp_signal="NONE_OBSERVED" if result is not None else "NOT_INSPECTED")
                payload = self.core.finish(c, row, outcome, safe_result=result)
            response.update(outcome=payload, result=result)
            response["decision"]["state"] = {"SUCCEEDED":"succeeded", "FAILED":"failed", "UNKNOWN":"unknown"}[status]
            return response
        except TimeoutError:
            # A timeout is not evidence of a successful or failed external action.
            # The local synthetic transaction was rolled back; no automatic redispatch occurs.
            with self.core.db.write_store() as c:
                row, _ = self.core._claimed_row(c, principal, decision.decision_id)
                outcome = ToolOutcome(decision_id=row["decision_id"], request_id=row["request_id"], status="UNKNOWN",
                    reason_code="TOOL_TIMEOUT", duration_ms=int((time.monotonic()-start)*1000))
                response["outcome"] = self.core.finish(c, row, outcome)
            response["decision"]["state"] = "unknown"
            return response

    def _call_catalogue(self, principal, data, decision_id, response):
        # Resolve the credential only for a committed, still-active claim.
        start = time.monotonic()
        scope = "catalogue.read"
        url = self.core.settings.catalogue_url
        with self.core.db.read_store() as c:
            c.begin_snapshot()
            _, active = self.core._claimed_row(c, principal, decision_id)
            reference = self.core.credential_reference(c, scope) if active else None

        result = None
        guard_categories = []
        status, reason = "FAILED", "EXECUTION_CONTEXT_CHANGED"
        if active:
            try:
                credential = self.core.broker.resolve(reference, scope=scope, audience=url)
                if self.core.claim_active(principal, decision_id):
                    sku = TOOL_MODELS[STORE_CATALOG_LOOKUP].model_validate(data.arguments).sku
                    result = lookup(url, sku, credential, timeout=self.core.settings.request_timeout)
                    if result is None:
                        reason = "CATALOGUE_NOT_FOUND"
                    else:
                        guard_categories = inspect_for_core(self.core, result, extra_secrets=(credential.secret,))
                        status, reason = "SUCCEEDED", "CATALOGUE_LOOKUP_COMPLETED"
            except BrokerUnavailable:
                reason = "CREDENTIAL_UNAVAILABLE"
            except CatalogueError as exc:
                status, reason = exc.status, exc.code
                if exc.blocked:
                    guard_categories = ["configured_credential"]

        with self.core.db.write_store() as c:
            row, still_active = self.core._claimed_row(c, principal, decision_id)
            release = "not_applicable"
            if guard_categories:
                result = None
                reason, release = "CATALOGUE_OUTPUT_BLOCKED", "withheld"
                self.core.events.append(c, event_type="data.guard_blocked", source="content_guard", actor_type="service",
                    agent_id=row["agent_id"], session_id=row["session_id"], task_id=row["task_id"],
                    request_id=row["request_id"], decision_id=decision_id, policy_version=row["policy_version"],
                    reason_code=reason, details={"direction":"output","kind":"tool","categories":guard_categories})
            elif status == "SUCCEEDED" and not still_active:
                result = None
                reason, release = "CATALOGUE_RESULT_CONTEXT_CHANGED", "withheld"
            elif status == "SUCCEEDED":
                release = "permitted"
            outcome = ToolOutcome(decision_id=decision_id, request_id=row["request_id"], status=status, reason_code=reason,
                duration_ms=int((time.monotonic()-start)*1000),
                output_bytes=len(canonical_json(result).encode("utf-8")) if result is not None else 0,
                dlp_signal="BLOCKED" if guard_categories else "NONE_OBSERVED" if result is not None else "NOT_INSPECTED",
                release_status=release)
            payload = self.core.finish(c, row, outcome, safe_result=result)
        response.update(outcome=payload, result=result)
        response["decision"]["state"] = {"SUCCEEDED":"succeeded", "FAILED":"failed", "UNKNOWN":"unknown"}[status]
        return response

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
