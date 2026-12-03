"""Bounded audit projections for NDJSON and spreadsheet-safe CSV export."""
import csv
from io import StringIO

from ..dlp import DEFAULT_ACTIONS, HARD_BLOCK_CLASSES
from ..security import canonical_json


_IDENTITY_FIELDS = ("actor_id", "agent_id", "session_id", "task_id", "decision_id", "policy_version", "decision", "reason_code")
_CSV_FIELDS = ("soc_product", "schema_version", "event_id", "sequence", "timestamp", "event_type", "actor_type", "source",
               *_IDENTITY_FIELDS, "outcome_status", "dlp_signal", "release_status", "dlp_counts")
_DLP_CLASSES = frozenset(DEFAULT_ACTIONS) | HARD_BLOCK_CLASSES


def _records(events):
    for event in events:
        record = {"soc_product":"agent_runtime_soc", "schema_version":1, "event_id":event.get("event_id"),
                  "sequence":event["seq"], "timestamp":event.get("occurred_at"), "event_type":event.get("event_type"),
                  "actor_type":event.get("actor_type"), "source":event.get("source")}
        for key in _IDENTITY_FIELDS:
            if event.get(key) is not None:
                record[key] = event[key]
        details = event.get("details", {})
        status = details.get("status")
        if status in ("SUCCEEDED", "FAILED", "UNKNOWN"):
            record["outcome_status"] = status
        dlp = details.get("dlp_signal")
        release = details.get("release_status")
        if dlp in ("NONE_OBSERVED","NOT_INSPECTED","REDACTED","BLOCKED"):
            record["dlp_signal"] = dlp
        if release in ("permitted","withheld","not_applicable","redacted","pending"):
            record["release_status"] = release
        redaction = details.get("audit_redaction")
        counts = details.get("dlp_counts", details.get("counts", redaction.get("counts") if isinstance(redaction, dict) else None))
        if isinstance(counts, dict):
            safe = {name: count for name, count in counts.items()
                    if name in _DLP_CLASSES and type(count) is int and 0 < count <= 1_000_000}
            if safe:
                record["dlp_counts"] = safe
        yield record


def export_events(events):
    return "".join(f"{canonical_json(record)}\n" for record in _records(events))


def _csv_cell(value):
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return canonical_json(value) if isinstance(value, dict) else value


def export_events_csv(events):
    output = StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=_CSV_FIELDS)
    writer.writeheader()
    writer.writerows({key: _csv_cell(value) for key, value in record.items()} for record in _records(events))
    return output.getvalue()
