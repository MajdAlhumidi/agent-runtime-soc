"""Bounded operator reports over recorded candidate policy evaluations."""

import csv
from collections import Counter
from io import StringIO
from typing import Annotated, Literal

from pydantic import BaseModel, Field, ValidationError

from .guardrails import inspect_for_core
from .identity import require_capability
from .schemas import DecisionValue, Identifier, Kind
from .storage.statements import Statement


ShadowGroup = Literal["policy", "tool", "agent"]
_CandidateResult = Literal["would_allow", "would_deny", "would_require_approval", "unavailable"]
_GROUP_FIELDS = {
    "policy": ("agent_id", "effective_version", "candidate_version"),
    "tool": ("kind", "action"),
    "agent": ("agent_id",),
}
_EFFECTIVE_COUNTS = {
    "ALLOW": "effective_allow",
    "DENY": "effective_deny",
    "REQUIRE_APPROVAL": "effective_require_approval",
}
_CANDIDATE_EQUIVALENT = {
    "ALLOW": "would_allow",
    "DENY": "would_deny",
    "REQUIRE_APPROVAL": "would_require_approval",
}


class _EvaluationDetails(BaseModel):
    kind: Kind
    action: Identifier
    effective_version: Annotated[int, Field(strict=True, ge=1)]
    effective_result: DecisionValue
    effective_reason_code: Identifier
    candidate_version: Identifier
    would_be_decision: _CandidateResult


class _ShadowJournalEvent(BaseModel):
    event_type: Literal["policy.shadow_evaluated"]
    source: Literal["policy_shadow"]
    actor_type: Literal["service"]
    agent_id: Identifier
    details: _EvaluationDetails


class ShadowReportWindow(BaseModel):
    oldest_seq: int | None
    newest_seq: int | None
    has_more: bool
    next_before: int | None
    scanned: int
    skipped: int


class ShadowReportRow(BaseModel):
    agent_id: Identifier | None = None
    kind: Kind | None = None
    action: Identifier | None = None
    effective_version: int | None = None
    candidate_version: Identifier | None = None
    evaluations: int = 0
    effective_allow: int = 0
    effective_deny: int = 0
    effective_require_approval: int = 0
    would_allow: int = 0
    would_deny: int = 0
    would_require_approval: int = 0
    unavailable: int = 0
    differences: int = 0


class ShadowReport(BaseModel):
    group_by: ShadowGroup
    agent_id: Identifier | None
    window: ShadowReportWindow
    rows: list[ShadowReportRow]


def build_shadow_report(
    core,
    operator,
    *,
    group_by: ShadowGroup = "policy",
    agent_id: str | None = None,
    before: int | None = None,
    limit: int = 1000,
) -> ShadowReport:
    """Use one read snapshot for credential recheck and tenant-scoped evidence."""
    with core.db.read_store() as repository:
        repository.begin_snapshot()
        require_capability(repository, operator, "read")
        if agent_id is None:
            records = repository.run(Statement.SHADOW_REPORT_PAGE, (before, limit + 1)).fetchall()
        else:
            records = repository.run(Statement.SHADOW_REPORT_AGENT_PAGE, (agent_id, before, limit + 1)).fetchall()

    fields = _GROUP_FIELDS[group_by]
    groups = {}
    skipped = 0
    page = records[:limit]
    for record in page:
        try:
            event = _ShadowJournalEvent.model_validate_json(record["payload"])
        except ValidationError:
            skipped += 1
            continue
        if event.agent_id != record["agent_id"]:
            skipped += 1
            continue
        details = event.details
        dimensions = {
            "agent_id": event.agent_id,
            "kind": details.kind,
            "action": details.action,
            "effective_version": details.effective_version,
            "candidate_version": details.candidate_version,
        }
        key = tuple("redacted" if isinstance(dimensions[field], str) and inspect_for_core(core, dimensions[field])
                    else dimensions[field] for field in fields)
        counts = groups.setdefault(key, Counter())
        counts["evaluations"] += 1
        counts[_EFFECTIVE_COUNTS[details.effective_result]] += 1
        counts[details.would_be_decision] += 1
        if (details.would_be_decision != "unavailable"
                and details.would_be_decision != _CANDIDATE_EQUIVALENT[details.effective_result]):
            counts["differences"] += 1

    has_more = len(records) > limit
    oldest_seq = page[-1]["seq"] if page else None
    visible_agent = "redacted" if agent_id is not None and inspect_for_core(core, agent_id) else agent_id
    return ShadowReport(group_by=group_by, agent_id=visible_agent, window=ShadowReportWindow(
        oldest_seq=oldest_seq, newest_seq=page[0]["seq"] if page else None,
        has_more=has_more, next_before=oldest_seq if has_more else None, scanned=len(page), skipped=skipped,
    ), rows=[
        ShadowReportRow(**dict(zip(fields, key)), **counts)
        for key, counts in sorted(groups.items())
    ])


def shadow_report_csv(report: ShadowReport) -> str:
    """Export the same aggregate rows with bounded identifiers and numeric counts."""
    output = StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=tuple(ShadowReportRow.model_fields))
    writer.writeheader()
    writer.writerows(row.model_dump() for row in report.rows)
    return output.getvalue()
