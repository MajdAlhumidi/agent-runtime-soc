"""Journal access for backups and migrations of the versionless schema."""
import sqlite3

from .repository import SQLiteRepository
from .statements import Statement


_VERSIONLESS = {
    Statement.AUDIT_CHECKPOINT: "SELECT * FROM audit_checkpoint WHERE singleton=1",
    Statement.EVENT_TAIL: "SELECT * FROM events ORDER BY seq DESC LIMIT 1",
    Statement.INTEGRITY_TAIL: "SELECT * FROM audit_integrity ORDER BY seq DESC LIMIT 1",
    Statement.JOURNAL_SCAN: """SELECT * FROM events e
        LEFT JOIN audit_integrity j USING(seq) ORDER BY e.seq""",
    Statement.EARLIEST_ORPHAN_INTEGRITY: """SELECT j.seq FROM audit_integrity j
        LEFT JOIN events e USING(seq) WHERE e.seq IS NULL ORDER BY j.seq LIMIT 1""",
    Statement.INTEGRITY_EXISTS: "SELECT 1 FROM audit_integrity LIMIT 1",
    Statement.JOURNAL_EVENTS: "SELECT * FROM events ORDER BY seq",
    Statement.INSERT_INTEGRITY: "INSERT INTO audit_integrity VALUES(?,?,?)",
    Statement.INSERT_CHECKPOINT: "INSERT INTO audit_checkpoint VALUES(1,?,?,?,?)",
    Statement.JOURNAL_EVENT_BY_ID: "SELECT * FROM events WHERE event_id=?",
    Statement.ADVANCE_CHECKPOINT: "UPDATE audit_checkpoint SET last_seq=?,head_digest=? WHERE singleton=1",
    Statement.EVENT_BY_DEDUP_KEY: "SELECT event_id FROM events WHERE dedup_key=?",
    Statement.INSERT_EVENT: """INSERT INTO events(event_id,dedup_key,occurred_at,event_type,agent_id,session_id,decision_id,payload)
        VALUES(?,?,?,?,?,?,?,?)""",
    Statement.EVENTS_ASC: "SELECT seq,payload FROM events WHERE seq>? ORDER BY seq ASC LIMIT ?",
    Statement.EVENTS_DESC: "SELECT seq,payload FROM events WHERE seq>? ORDER BY seq DESC LIMIT ?",
}


class VersionlessJournal:
    def __init__(self, connection: sqlite3.Connection):
        self._connection = connection

    def run(self, statement: Statement, params: tuple = ()) -> sqlite3.Cursor:
        return self._connection.execute(_VERSIONLESS[statement], params)


def journal_repository(connection):
    if not isinstance(connection, sqlite3.Connection):
        return connection
    if any(column[1] == "tenant_id" for column in connection.execute("PRAGMA table_info(events)")):
        return SQLiteRepository(connection)
    return VersionlessJournal(connection)
