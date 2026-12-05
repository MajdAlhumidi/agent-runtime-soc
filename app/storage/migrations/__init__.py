"""Installation-global forward migrations, serialized in one SQLite write."""
import sqlite3
import time

from . import v0001, v0002, v0003, v0004, v0005, v0006, v0007, v0008, v0009, v0010, v0011, v0012, v0013, v0014, v0015


MIGRATIONS = (
    ("0001", "baseline", v0001.apply),
    ("0002", "tenant_keys", v0002.apply),
    ("0003", "policy_shadowing", v0003.apply),
    ("0004", "credential_brokering", v0004.apply),
    ("0005", "audit_canonical_versioning", v0005.apply),
    ("0006", "dlp_policies", v0006.apply),
    ("0007", "taint_provenance", v0007.apply),
    ("0008", "sequence_history", v0008.apply),
    ("0009", "parameter_policy", v0009.apply),
    ("0010", "mcp_registry", v0010.apply),
    ("0011", "encryption_at_rest", v0011.apply),
    ("0012", "on_behalf_of_identity", v0012.apply),
    ("0013", "memory_security", v0013.apply),
    ("0014", "circuit_breakers", v0014.apply),
    ("0015", "agent_inventory", v0015.apply),
)


def run_migrations(connection, *, key_provider=None, initial_key_id="local-1"):
    if connection.in_transaction:
        raise sqlite3.DatabaseError("MIGRATION_REQUIRES_AUTOCOMMIT")
    connection.execute("PRAGMA secure_delete=ON")
    connection.execute("PRAGMA foreign_keys=OFF")
    try:
        if connection.execute("PRAGMA foreign_keys").fetchone()[0] != 0:
            raise sqlite3.DatabaseError("MIGRATION_FOREIGN_KEY_MODE")
        connection.execute("BEGIN IMMEDIATE")
        upgrading = connection.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='events'").fetchone() is not None
        connection.execute("""CREATE TABLE IF NOT EXISTS schema_migrations (
            version TEXT PRIMARY KEY NOT NULL, name TEXT NOT NULL, applied_at REAL NOT NULL
        )""")
        historical = [(row["version"], row["name"]) for row in connection.execute(
            "SELECT version,name FROM schema_migrations ORDER BY version"
        )]
        if historical != [(version, name) for version, name, _ in MIGRATIONS[:len(historical)]]:
            raise sqlite3.DatabaseError("MIGRATION_HISTORY_UNSUPPORTED")

        pending = MIGRATIONS[len(historical):]
        for version, name, apply in pending:
            if version == "0011":
                if connection.execute("PRAGMA foreign_key_check").fetchone() is not None:
                    raise sqlite3.DatabaseError("MIGRATION_FOREIGN_KEY_CHECK_FAILED")
                apply(connection, provider=key_provider, initial_key_id=initial_key_id, upgrade=upgrading)
            else:
                apply(connection)
            connection.execute("INSERT INTO schema_migrations(version,name,applied_at) VALUES(?,?,?)",
                               (version, name, time.time()))
        if pending and connection.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise sqlite3.DatabaseError("MIGRATION_FOREIGN_KEY_CHECK_FAILED")
        connection.commit()
    except BaseException:
        if connection.in_transaction:
            connection.rollback()
        raise
    finally:
        connection.execute("PRAGMA foreign_keys=ON")
        if connection.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
            raise sqlite3.DatabaseError("FOREIGN_KEYS_REQUIRED")
