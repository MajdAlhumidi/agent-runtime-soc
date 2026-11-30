import time
from ..core import SecurityCore, Principal, SocError
from ..schemas import ActionRequest, ToolCall, ToolOutcome, Identifier
from ..security import canonical_json
from ..actions import TOOL_MODELS
from pydantic import TypeAdapter, ValidationError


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
        start = time.monotonic()
        try:
            with self.core.db.write() as c:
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
            with self.core.db.write() as c:
                row, _ = self.core._claimed_row(c, principal, decision.decision_id)
                outcome = ToolOutcome(decision_id=row["decision_id"], request_id=row["request_id"], status="UNKNOWN",
                    reason_code="TOOL_TIMEOUT", duration_ms=int((time.monotonic()-start)*1000))
                response["outcome"] = self.core.finish(c, row, outcome)
            response["decision"]["state"] = "unknown"
            return response

    @staticmethod
    def _perform(c, row, args):
        item = c.execute("SELECT * FROM mock_catalog WHERE sku=?", (args["sku"],)).fetchone()
        if item is None:
            return None
        if row["name"] == "discount_apply":
            c.execute("UPDATE mock_catalog SET discount_percentage=? WHERE sku=?", (args["percentage"], args["sku"]))
        elif row["name"] != "catalog_lookup":
            raise SocError("TOOL_NOT_REGISTERED", 403)
        c.execute("INSERT INTO mock_tool_runs(decision_id,name,completed_at) VALUES(?,?,?)",
                  (row["decision_id"], row["name"], time.time()))
        item = c.execute("SELECT * FROM mock_catalog WHERE sku=?", (args["sku"],)).fetchone()
        return {"sku": item["sku"], "title": item["title"], "price_cents": item["price_cents"],
                "discount_percentage": item["discount_percentage"], "synthetic": True}
