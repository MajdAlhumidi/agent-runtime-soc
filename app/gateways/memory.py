"""Authenticated lease-private memory with expiry, provenance and audit."""
from dataclasses import dataclass, field
import time

from ..delegation import MEMORY_TARGET
from ..dlp import action_for
from ..errors import SocError
from ..guardrails import inspect_dlp
from ..memory_provenance import (MemoryAddress, memory_metadata, read_metadata,
                                 record_memory_signal, write_attribution)
from ..provenance import Evidence, Source, evidence, session_mask
from ..schemas import ActionRequest, MEMORY_TTL_DEFAULT, ToolOutcome
from ..security import now
from ..storage.statements import Statement


@dataclass(slots=True)
class MemoryResult:
    reason: str
    result: dict | None = field(default=None, repr=False)
    metadata: dict | None = None
    record: Evidence | None = None
    dlp_signal: str = "NOT_INSPECTED"
    release: str = "not_applicable"
    output_bytes: int = 0


class MemoryGateway:
    def __init__(self, core):
        self.core = core

    def access(self, principal, data, *, operation="read", memory_lease=None):
        args = data.model_dump(include={"key", "value", "ttl_seconds", "if_revision"}, exclude_none=True)
        if not self.core.db.memory_lifecycle and (operation == "delete" or {"ttl_seconds", "if_revision"} & args.keys()):
            raise SocError("MEMORY_MIGRATION_REQUIRED", 503)
        action = ActionRequest(session_id=data.session_id, request_id=data.request_id, kind="memory",
                               name=f"memory_{operation}", target=MEMORY_TARGET, arguments=args)
        authorization = self.core.authorize(principal, action, claim=True, memory_lease=memory_lease)
        decision = authorization.decision
        response = {"decision": decision.model_dump(mode="json"), "outcome": None, "result": None}
        if not authorization.dispatch:
            if decision.decision == "ALLOW" and decision.decision_id:
                response["outcome"], response["result"] = self.core.read_outcome(
                    principal, decision.decision_id, memory_lease=memory_lease
                )
            return response

        args = authorization.action.arguments
        start = time.monotonic()
        with self.core.db.write_store() as c:
            row, active, session = self.core._claimed_row(c, principal, decision.decision_id, memory_lease=memory_lease)
            result = MemoryResult("EXECUTION_CONTEXT_CHANGED")
            if active:
                address = MemoryAddress.for_claim(row, args["key"], authorization.delegation)
                captured = now()
                if operation == "write":
                    result = self._write(c, address, row, session, principal, args, captured)
                elif operation == "delete":
                    result = self._delete(c, address, args["if_revision"], captured)
                else:
                    result = self._read(c, address, row, principal, authorization, captured)
            status = "SUCCEEDED" if result.result is not None else "FAILED"
            provenance = None
            if result.metadata is not None:
                provenance = {**result.metadata, "source": "protected_memory_adapter", "session_id": row["session_id"],
                              "access": operation}
            outcome = ToolOutcome(decision_id=row["decision_id"], request_id=row["request_id"], status=status,
                reason_code=result.reason, duration_ms=int((time.monotonic()-start)*1000), output_bytes=result.output_bytes,
                dlp_signal=result.dlp_signal, release_status=result.release)
            response["outcome"] = self.core.finish(c, row, outcome, safe_result=result.metadata, provenance=provenance,
                                                   record=result.record, session=session)
            response["result"] = result.result
            response["decision"]["state"] = "succeeded" if status == "SUCCEEDED" else "failed"
        return response

    def _write(self, c, address, row, session, principal, args, captured):
        record = evidence(Source.MEMORY_WRITE, inherited=session_mask(session))
        ttl = args.get("ttl_seconds", MEMORY_TTL_DEFAULT)
        value = args["value"]
        expires_at = None
        if self.core.db.memory_lifecycle:
            attribution = write_attribution(address, row, principal, record, value)
            stored = c.run(Statement.PUT_MEMORY, (*address.parameters(), value, record.provenance_id, captured, ttl,
                                                 attribution, args.get("if_revision")))
            if stored.rowcount != 1:
                return MemoryResult("MEMORY_REVISION_CONFLICT")
            c.run(Statement.PRUNE_EXPIRED_MEMORY, (address.agent_id, address.session_id, address.namespace, captured))
            expires_at = captured + ttl
        else:
            c.run(Statement.UPSERT_MEMORY, (*address.parameters(), value, "demo_unverified", record.provenance_id, captured))
        metadata = memory_metadata(record.provenance_id, "demo_unverified", record.mask, expires_at, row["decision_id"])
        record_memory_signal(self.core, c, row, principal, value, metadata, "write")
        return MemoryResult("MEMORY_WRITE_COMPLETED", metadata, metadata, record, "NONE_OBSERVED", "permitted")

    def _read(self, c, address, row, principal, authorization, captured):
        if self.core.db.memory_lifecycle:
            item = c.run(Statement.LIVE_MEMORY, (*address.parameters(), captured)).fetchone()
        else:
            item = c.run(Statement.MEMORY_BY_KEY, (address.agent_id, address.session_id, address.key)).fetchone()
        if item is None:
            return MemoryResult("MEMORY_NOT_FOUND")
        metadata = read_metadata(item, address)
        record_memory_signal(self.core, c, row, principal, item["value"], metadata, "read")
        private = (authorization.delegation.subject,) if authorization.delegation is not None else ()
        guard = inspect_dlp(self.core, {"value": item["value"]}, extra_secrets=private)
        verdict = action_for(guard, authorization.dlp_policy.actions)
        permitted = verdict not in {"block", "require_approval"}
        reason = "MEMORY_READ_COMPLETED" if permitted else "SENSITIVE_MEMORY_OUTPUT_BLOCKED"
        record = evidence(Source.MEMORY_READ, parent_id=item["parent_provenance_id"], entered=permitted)
        if verdict != "clear":
            self.core.record_dlp(c, row, guard, verdict, direction="output", reason=reason)
        if not permitted:
            return MemoryResult(reason, record=record, dlp_signal="BLOCKED", release="withheld")
        return MemoryResult(reason, {**metadata, **guard.value}, metadata, record,
                            "REDACTED" if verdict == "mask" else "NONE_OBSERVED", "permitted",
                            len(guard.value["value"].encode("utf-8")))

    @staticmethod
    def _delete(c, address, revision, captured):
        removed = c.run(Statement.DELETE_CURRENT_MEMORY, (*address.parameters(), captured, revision))
        if removed.rowcount != 1:
            return MemoryResult("MEMORY_REVISION_CONFLICT")
        metadata = {"revision": revision, "deleted": True}
        return MemoryResult("MEMORY_DELETE_COMPLETED", metadata, metadata)
