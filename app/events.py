import json
import sqlite3
from collections import Counter
from functools import partial
from .actions import STORE_CATALOG_LOOKUP
from .dlp import inspect
from .provenance import Evidence, labels
from .schemas import SecurityEvent
from .security import canonical_json, new_id, now
from .sequence_policy import STEP_BITS, Step, history_scope
from .audit import append_integrity, journal_tail_matches
from .storage.statements import Statement
from .storage.journal import journal_repository


class EventCollector:
    """Store only explicit, application-generated event fields and safe metadata."""

    def __init__(self, *, known_secrets=()):
        self._known_secrets = tuple(known_secrets)
        self.append = partial(self.append, known_secrets=self._known_secrets)

    @staticmethod
    def provenance_details(mask: int, evidence: Evidence | None = None):
        fields = {"taint": labels(mask)}
        if evidence is not None:
            fields["data_provenance"] = evidence.details()
        return fields

    @staticmethod
    def decision_steps(row):
        if row["state"] == "claimed":
            return STEP_BITS[Step.CLAIMED]
        if row["state"] == "denied" and row["reason_code"] != "SESSION_NOT_ACTIVE":
            return STEP_BITS[Step.DENIED]
        return 0

    @staticmethod
    def outcome_steps(name, outcome):
        if outcome.status in {"FAILED", "UNKNOWN"}:
            return STEP_BITS[Step.FAILED]
        if outcome.release_status != "permitted":
            return 0
        steps = STEP_BITS[Step.SENSITIVE_ACCESS] if outcome.dlp_signal == "REDACTED" else 0
        if name in {"catalog_lookup", STORE_CATALOG_LOOKUP}:
            steps |= STEP_BITS[Step.CATALOGUE_READ]
        if name == "memory_read":
            steps |= STEP_BITS[Step.MEMORY_READ] | STEP_BITS[Step.SENSITIVE_ACCESS]
        return steps

    @staticmethod
    def append(connection, *, event_type, source, actor_type, dedup_key=None, known_secrets=(),
               sequence_session=None, sequence_steps=0, **fields):
        connection = journal_repository(connection)
        if dedup_key is not None and inspect(dedup_key, known_secrets=known_secrets).counts:
            raise sqlite3.DatabaseError("DLP_EVENT_DEDUP_KEY_INVALID")
        # Event producers supply authority fields from the server. Review request
        # IDs and the free-form details before either reaches the durable journal.
        evidence = {key: fields[key] for key in ("request_id", "details") if key in fields}
        if evidence:
            review = inspect(evidence, known_secrets=known_secrets)
            if review.counts:
                if not isinstance(review.value, dict):
                    raise sqlite3.DatabaseError("DLP_EVENT_EVIDENCE_UNAVAILABLE")
                fields.update(review.value)
                fields["details"] = {**fields.get("details", {}),
                    "audit_redaction": {"counts": review.counts, "status": "masked"}}
        event = SecurityEvent(event_id=new_id(), occurred_at=now(), event_type=event_type,
                              source=source, actor_type=actor_type, **fields)
        if not journal_tail_matches(connection):
            raise sqlite3.DatabaseError("JOURNAL_TAIL_INCONSISTENT")
        if dedup_key is not None:
            existing = connection.run(Statement.EVENT_BY_DEDUP_KEY, (dedup_key,)).fetchone()
            if existing:
                return existing["event_id"]
        values = (event.event_id, dedup_key, event.occurred_at, event.event_type, event.agent_id,
                  event.session_id, event.decision_id, canonical_json(event.model_dump()))
        if sequence_steps:
            if (sequence_session is None or event.agent_id != sequence_session["agent_id"]
                    or event.session_id != sequence_session["session_id"] or event.decision_id is None):
                raise sqlite3.DatabaseError("SEQUENCE_SCOPE_UNAVAILABLE")
            connection.run(Statement.INSERT_SEQUENCE_EVENT, (*values, history_scope(sequence_session), sequence_steps))
        else:
            connection.run(Statement.INSERT_EVENT, values)
        append_integrity(connection, event.event_id)
        return event.event_id

    def event_copy(self, event):
        """Redact an older record for presentation without changing audit bytes."""
        metadata = {key: value for key, value in event.items() if key != "details"}
        identity = inspect(metadata, known_secrets=self._known_secrets)
        projected = identity.value
        if not isinstance(projected, dict):
            projected = {"event_id": None, "occurred_at": None, "event_type": "redacted",
                         "actor_type": "service", "source": "content_guard"}
        review = inspect(event.get("details", {}), known_secrets=self._known_secrets)
        details = review.value if isinstance(review.value, dict) else {}
        if identity.counts or review.counts:
            details["audit_redaction"] = {"counts": dict(Counter(identity.counts) + Counter(review.counts)), "status": "masked"}
        return {**projected, "details": details}

    def view(self, row):
        return {**self.event_copy(json.loads(row["payload"])), "seq": row["seq"]}

    def page(self, connection, *, after=0, limit=100, latest=False):
        connection = journal_repository(connection)
        rows = connection.run(Statement.EVENTS_DESC if latest else Statement.EVENTS_ASC,
                                  (after, limit)).fetchall()
        return [self.view(row) for row in rows]
