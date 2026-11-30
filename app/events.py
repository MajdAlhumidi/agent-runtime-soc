import json
import sqlite3
from .schemas import SecurityEvent
from .security import canonical_json, new_id, now
from .audit import append_integrity, journal_tail_matches


class EventCollector:
    """Store only explicit, application-generated event fields and safe metadata."""

    @staticmethod
    def append(connection, *, event_type, source, actor_type, dedup_key=None, **fields):
        event = SecurityEvent(event_id=new_id(), occurred_at=now(), event_type=event_type,
                              source=source, actor_type=actor_type, **fields)
        if not journal_tail_matches(connection):
            raise sqlite3.DatabaseError("JOURNAL_TAIL_INCONSISTENT")
        if dedup_key is not None:
            existing = connection.execute("SELECT event_id FROM events WHERE dedup_key=?", (dedup_key,)).fetchone()
            if existing:
                return existing["event_id"]
        inserted = connection.execute("INSERT INTO events(event_id,dedup_key,occurred_at,event_type,agent_id,session_id,decision_id,payload) VALUES(?,?,?,?,?,?,?,?)",
                           (event.event_id, dedup_key, event.occurred_at, event.event_type, event.agent_id,
                            event.session_id, event.decision_id, canonical_json(event.model_dump())))
        append_integrity(connection, inserted.lastrowid)
        return event.event_id

    @staticmethod
    def page(connection, *, after=0, limit=100, latest=False):
        order = "DESC" if latest else "ASC"
        rows = connection.execute(f"SELECT seq,payload FROM events WHERE seq>? ORDER BY seq {order} LIMIT ?",
                                  (after, limit)).fetchall()
        return [{"seq": row["seq"], **json.loads(row["payload"])} for row in rows]
