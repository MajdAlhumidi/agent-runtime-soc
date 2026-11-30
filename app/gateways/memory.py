"""Session-scoped synthetic memory adapter. Audit metadata excludes stored content."""
import time
from ..schemas import ActionRequest, ToolOutcome
from ..security import new_id, now


class MemoryGateway:
    def __init__(self, core):
        self.core = core

    def access(self, principal, data, *, write=False):
        name = "memory_write" if write else "memory_read"
        args = {"key": data.key}
        if write:
            args["value"] = data.value
        action = ActionRequest(session_id=data.session_id, request_id=data.request_id, kind="memory", name=name,
                               target="demo_memory", arguments=args)
        authorization = self.core.authorize(principal, action, claim=True)
        decision = authorization.decision
        response = {"decision":decision.model_dump(mode="json"), "outcome":None, "result":None}
        if not authorization.dispatch:
            if decision.decision == "ALLOW" and decision.decision_id:
                response["outcome"], response["result"] = self.core.read_outcome(principal, decision.decision_id)
            return response
        start = time.monotonic()
        with self.core.db.write() as c:
            row, active = self.core._claimed_row(c, principal, decision.decision_id)
            provenance = None
            value, metadata = None, None
            status, reason = "FAILED", "EXECUTION_CONTEXT_CHANGED"
            if active:
                if write:
                    provenance_id = new_id()
                    c.execute("""INSERT INTO memory_entries(agent_id,session_id,namespace,item_key,value,classification,provenance_id,updated_at)
                        VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(agent_id,session_id,namespace,item_key) DO UPDATE SET
                        value=excluded.value,classification=excluded.classification,provenance_id=excluded.provenance_id,updated_at=excluded.updated_at""",
                        (principal.agent_id, data.session_id, "demo_memory", data.key, data.value, "synthetic", provenance_id, now()))
                    metadata = {"provenance_id":provenance_id, "classification":"synthetic"}
                    status, reason = "SUCCEEDED", "MEMORY_WRITE_COMPLETED"
                else:
                    item = c.execute("SELECT value,classification,provenance_id FROM memory_entries WHERE agent_id=? AND session_id=? AND namespace='demo_memory' AND item_key=?",
                                     (principal.agent_id, data.session_id, data.key)).fetchone()
                    if item:
                        value = item["value"]
                        metadata = {"provenance_id":item["provenance_id"], "classification":item["classification"]}
                        status, reason = "SUCCEEDED", "MEMORY_READ_COMPLETED"
                    else:
                        reason = "MEMORY_NOT_FOUND"
            if metadata is not None:
                provenance = {**metadata, "source":"protected_memory_adapter", "session_id":data.session_id,
                              "access":"write" if write else "read"}
            result = dict(metadata) if metadata is not None else None
            if result is not None and not write:
                result["value"] = value
            outcome = ToolOutcome(decision_id=row["decision_id"], request_id=row["request_id"], status=status, reason_code=reason,
                duration_ms=int((time.monotonic()-start)*1000), output_bytes=len(value.encode("utf-8")) if value is not None else 0)
            response["outcome"] = self.core.finish(c, row, outcome, safe_result=metadata, provenance=provenance)
            response["result"] = result
            response["decision"]["state"] = "succeeded" if status == "SUCCEEDED" else "failed"
        return response
