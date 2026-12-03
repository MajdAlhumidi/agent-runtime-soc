"""Add lease-private memory lifetime and encrypted write attribution."""
from ..sensitive_columns import SENSITIVE_COLUMNS_V0013
from ..sqlite import lookup_expression, register_ciphertext_guards, register_live_views


def apply(connection):
    # Legacy rows expire relative to their original write, including on upgrade.
    connection.execute("""ALTER TABLE memory_entries ADD COLUMN ttl_seconds INTEGER NOT NULL DEFAULT 86400
        CHECK(typeof(ttl_seconds)='integer' AND ttl_seconds BETWEEN 1 AND 604800)""")
    connection.execute("ALTER TABLE memory_entries ADD COLUMN write_provenance TEXT")
    connection.execute("""ALTER TABLE sessions ADD COLUMN bind_memory INTEGER NOT NULL DEFAULT 0
        CHECK(bind_memory IN (0,1))""")
    connection.execute(f"""CREATE INDEX memory_expiry ON memory_entries
        (tenant_id,agent_id,session_id,{lookup_expression('namespace')},updated_at+ttl_seconds)""")
    for table in ("sessions", "memory_entries"):
        connection.execute(f"DROP VIEW soc_read_{table}")
    for event in ("insert", "update"):
        connection.execute(f"DROP TRIGGER storage_memory_entries_sealed_{event}")
    register_live_views(connection, {table: SENSITIVE_COLUMNS_V0013[table] for table in ("sessions", "memory_entries")})
    register_ciphertext_guards(connection, {"memory_entries": SENSITIVE_COLUMNS_V0013["memory_entries"]})
