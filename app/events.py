import json
import sqlite3
from .schemas import SecurityEvent
from .security import canonical_json, new_id, now
from .audit import append_integrity, journal_tail_matches
from .storage.statements import Statement
from .storage.journal import journal_repository


class EventCollector:
    """Store only explicit, application-generated event fields and safe metadata."""

    @staticmethod
    def append(connection, *, event_type, source, actor_type, dedup_key=None, **fields):
        connection = journal_repository(connection)
        event = SecurityEvent(event_id=new_id(), occurred_at=now(), event_type=event_type,
                              source=source, actor_type=actor_type, **fields)
        if not journal_tail_matches(connection):
            raise sqlite3.DatabaseError("JOURNAL_TAIL_INCONSISTENT")
        if dedup_key is not None:
            existing = connection.run(Statement.EVENT_BY_DEDUP_KEY, (dedup_key,)).fetchone()
            if existing:
                return existing["event_id"]
        connection.run(Statement.INSERT_EVENT,
                           (event.event_id, dedup_key, event.occurred_at, event.event_type, event.agent_id,
                            event.session_id, event.decision_id, canonical_json(event.model_dump())))
        append_integrity(connection, event.event_id)
        return event.event_id

    @staticmethod
    def page(connection, *, after=0, limit=100, latest=False):
        connection = journal_repository(connection)
        rows = connection.run(Statement.EVENTS_DESC if latest else Statement.EVENTS_ASC,
                                  (after, limit)).fetchall()
        return [{"seq": row["seq"], **json.loads(row["payload"])} for row in rows]
