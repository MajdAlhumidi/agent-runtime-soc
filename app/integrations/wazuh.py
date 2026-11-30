"""Flat, bounded JSON records suitable for a configured SIEM log collector."""
from ..security import canonical_json


def export_events(events):
    lines = []
    for event in events:
        record = {"soc_product":"agent_runtime_soc", "schema_version":1, "event_id":event["event_id"],
                  "sequence":event["seq"], "timestamp":event["occurred_at"], "event_type":event["event_type"],
                  "actor_type":event["actor_type"], "source":event["source"]}
        for key in ("actor_id","agent_id","session_id","task_id","decision_id","policy_version","decision","reason_code"):
            if event.get(key) is not None:
                record[key] = event[key]
        status = event.get("details",{}).get("status")
        if status in {"SUCCEEDED", "FAILED", "UNKNOWN"}:
            record["outcome_status"] = status
        dlp = event.get("details",{}).get("dlp_signal")
        release = event.get("details",{}).get("release_status")
        if dlp in {"NONE_OBSERVED","NOT_INSPECTED","REDACTED","BLOCKED"}:
            record["dlp_signal"] = dlp
        if release in {"permitted","withheld","not_applicable"}:
            record["release_status"] = release
        lines.append(canonical_json(record))
    return "\n".join(lines)+("\n" if lines else "")
