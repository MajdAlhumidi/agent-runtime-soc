"""Version the local journal without updating any existing hash inputs."""
import sqlite3

from ...audit import verify_journal
from ..tenant import current_tenant


def _journal_identity(connection):
    report = verify_journal(connection)
    if report["status"] != "verified":
        raise sqlite3.DatabaseError("MIGRATION_JOURNAL_VERIFICATION_FAILED")
    return tuple(report[key] for key in ("checked_events", "baseline_seq", "last_seq", "head_digest"))


def apply(connection):
    previous = _journal_identity(connection)
    connection.execute("""ALTER TABLE audit_integrity ADD COLUMN canonical_version INTEGER NOT NULL DEFAULT 0
        CHECK(typeof(canonical_version) = 'integer' AND canonical_version >= 0)""")
    connection.execute("""ALTER TABLE audit_integrity ADD COLUMN chain_id TEXT NOT NULL DEFAULT 'default'
        CHECK(length(chain_id) > 0)""")
    connection.execute("""ALTER TABLE audit_checkpoint ADD COLUMN chain_id TEXT NOT NULL DEFAULT 'default'
        CHECK(length(chain_id) > 0)""")
    connection.execute("""ALTER TABLE audit_checkpoint ADD COLUMN canonical_v1_start_seq INTEGER NOT NULL DEFAULT 1
        CHECK(typeof(canonical_v1_start_seq) = 'integer' AND canonical_v1_start_seq > 0)""")
    connection.execute("""UPDATE audit_checkpoint SET canonical_v1_start_seq=MAX(last_seq,sequence_floor)+1
        WHERE tenant_id=? AND singleton=1""", (current_tenant(),))
    if _journal_identity(connection) != previous:
        raise sqlite3.DatabaseError("MIGRATION_JOURNAL_CHANGED")
