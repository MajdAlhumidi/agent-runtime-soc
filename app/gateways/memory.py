"""Session-scoped synthetic memory adapter. Audit metadata excludes stored content."""
import time

from ..dlp import action_for
from ..guardrails import inspect_dlp
from ..provenance import Source, evidence, session_mask
from ..schemas import ActionRequest, ToolOutcome
from ..security import now
from ..storage.statements import Statement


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
        response = {"decision": decision.model_dump(mode="json"), "outcome": None, "result": None}
        if not authorization.dispatch:
            if decision.decision == "ALLOW" and decision.decision_id:
                response["outcome"], response["result"] = self.core.read_outcome(principal, decision.decision_id)
            return response
        args = authorization.action.arguments
        dlp_policy = authorization.dlp_policy
        start = time.monotonic()
        with self.core.db.write_store() as c:
            row, active, session = self.core._claimed_row(c, principal, decision.decision_id)
            provenance, result, metadata = None, None, None
            record = None
            signal, release = "NOT_INSPECTED", "not_applicable"
            status, reason = "FAILED", "EXECUTION_CONTEXT_CHANGED"
            if active and write:
                record = evidence(Source.MEMORY_WRITE, inherited=session_mask(session))
                provenance_id = record.provenance_id
                c.run(Statement.UPSERT_MEMORY,
                      (principal.agent_id, row["session_id"], "demo_memory", args["key"], args["value"],
                       "demo_unverified", provenance_id, now()))
                metadata = {"provenance_id": provenance_id, "classification": "demo_unverified"}
                result = metadata
                status, reason = "SUCCEEDED", "MEMORY_WRITE_COMPLETED"
                signal, release = "NONE_OBSERVED", "permitted"
            elif active:
                item = c.run(Statement.MEMORY_BY_KEY,
                             (principal.agent_id, row["session_id"], args["key"])).fetchone()
                if item:
                    guard = inspect_dlp(self.core, {"value": item["value"], "provenance_id": item["provenance_id"],
                                                   "classification": item["classification"]})
                    verdict = action_for(guard, dlp_policy.actions)
                    if verdict in {"block", "require_approval"}:
                        reason = "SENSITIVE_MEMORY_OUTPUT_BLOCKED"
                        signal, release = "BLOCKED", "withheld"
                    else:
                        result = guard.value
                        metadata = {key: result[key] for key in ("provenance_id", "classification")}
                        status, reason = "SUCCEEDED", "MEMORY_READ_COMPLETED"
                        signal, release = ("REDACTED" if verdict == "mask" else "NONE_OBSERVED"), "permitted"
                    if verdict != "clear":
                        self.core.record_dlp(c, row, guard, verdict, direction="output", reason=reason)
                    record = evidence(Source.MEMORY_READ, parent_id=item["parent_provenance_id"], entered=release == "permitted")
                else:
                    reason = "MEMORY_NOT_FOUND"
            if metadata is not None:
                provenance = {**metadata, "source": "protected_memory_adapter", "session_id": row["session_id"],
                              "access": "write" if write else "read"}
            outcome = ToolOutcome(decision_id=row["decision_id"], request_id=row["request_id"], status=status,
                reason_code=reason, duration_ms=int((time.monotonic()-start)*1000),
                output_bytes=len(result["value"].encode("utf-8")) if result is not None and not write else 0,
                dlp_signal=signal, release_status=release)
            response["outcome"] = self.core.finish(c, row, outcome, safe_result=metadata, provenance=provenance,
                                                   record=record, session=session)
            response["result"] = result
            response["decision"]["state"] = "succeeded" if status == "SUCCEEDED" else "failed"
        return response
