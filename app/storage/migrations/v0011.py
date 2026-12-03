"""Encrypt the sensitive registry in place and retain tenant-scoped equality indexes."""
import hashlib
import sqlite3

from ..sensitive_columns import SENSITIVE_COLUMNS_V0011

from ...crypto import FIELD_OVERHEAD, KeyCache
from ...key_provider import INITIAL_LOCAL_KEY
from ..sqlite import (SQLiteEncryption, configured_provider, encrypt_existing_fields, lookup_expression,
                      register_ciphertext_guards, register_live_views, verified_journal_identities)


def _content(connection, table, primary_key):
    digest = hashlib.sha256()
    count = 0
    for row in connection.execute(f"SELECT rowid,* FROM {table} ORDER BY {primary_key}"):
        digest.update(repr(tuple(row)).encode("utf-8") + b"\n")
        count += 1
    return count, digest.digest()


def _allow_envelope(connection, table, primary_key, plain_check, sealed_check):
    """Preserve data and all other constraints while extending a CHECK to BLOBs."""
    definition = connection.execute("SELECT sql FROM sqlite_schema WHERE type='table' AND name=?", (table,)).fetchone()[0]
    if definition.count(plain_check) != 1:
        raise sqlite3.DatabaseError("SENSITIVE_LENGTH_CONSTRAINT_MISSING")
    objects = [row[0] for row in connection.execute(
        "SELECT sql FROM sqlite_schema WHERE tbl_name=? AND type IN ('index','trigger') AND sql IS NOT NULL",
        (table,),
    )]
    staging = f"soc_stage_{table}"
    before = _content(connection, table, primary_key)
    sql = definition.replace(f"CREATE TABLE {table}", f"CREATE TABLE {staging}", 1)
    connection.execute(sql.replace(plain_check, f"({plain_check} OR {sealed_check})", 1))
    columns = ",".join(row[1] for row in connection.execute(f"PRAGMA table_info({table})"))
    connection.execute(f"INSERT INTO {staging}(rowid,{columns}) SELECT rowid,* FROM {table}")
    if _content(connection, staging, primary_key) != before:
        raise sqlite3.DatabaseError("SENSITIVE_TABLE_COPY_MISMATCH")
    connection.execute(f"DROP TABLE {table}")
    connection.execute(f"ALTER TABLE {staging} RENAME TO {table}")
    for sql in objects:
        connection.execute(sql)


def _index(connection, table, name, fields, *, unique=False, where=""):
    expressions = ",".join(lookup_expression(field[1:]) if field.startswith("@") else field for field in fields)
    uniqueness = "UNIQUE " if unique else ""
    connection.execute(f"CREATE {uniqueness}INDEX {name} ON {table} ({expressions}) {where}")


def apply(connection, *, provider=None, initial_key_id=INITIAL_LOCAL_KEY, upgrade=True):
    provider = provider if provider is not None else configured_provider(connection)
    audit_before = verified_journal_identities(connection, encrypted=False)
    connection.execute("""CREATE TABLE storage_keys (
        tenant_id TEXT NOT NULL DEFAULT 'default' PRIMARY KEY,
        generation BLOB NOT NULL CHECK(typeof(generation)='blob' AND length(generation)=16),
        key_id TEXT NOT NULL,
        wrapped BLOB NOT NULL CHECK(typeof(wrapped)='blob' AND length(wrapped)>0),
        wrap_version INTEGER NOT NULL CHECK(wrap_version=1),
        cleanup_pending INTEGER NOT NULL DEFAULT 0 CHECK(cleanup_pending IN (0,1))
    )""")
    connection.execute("""CREATE TABLE storage_key_rotations (
        tenant_id TEXT NOT NULL DEFAULT 'default',
        operation_id TEXT NOT NULL,
        key_id TEXT NOT NULL,
        mode TEXT NOT NULL CHECK(mode IN ('rewrap','reencrypt')),
        PRIMARY KEY(tenant_id,operation_id),
        FOREIGN KEY(tenant_id) REFERENCES storage_keys(tenant_id)
    )""")
    _allow_envelope(connection, "mcp_servers", "tenant_id,server_id", "length(endpoint_digest)=64",
                           f"typeof(endpoint_digest)='blob' AND length(endpoint_digest)={FIELD_OVERHEAD + 64}")
    _allow_envelope(connection, "tool_rate_counters", "tenant_id,agent_id,scope_key,tool_name",
                           "length(scope_key) BETWEEN 3 AND 82",
                           f"typeof(scope_key)='blob' AND length(scope_key) BETWEEN {FIELD_OVERHEAD + 3} AND {FIELD_OVERHEAD + 82}")

    _allow_envelope(connection, "credential_references", "tenant_id,scope",
                    "locator = 'SOC_LLM_UPSTREAM_KEY'", "typeof(locator)='blob'")

    encrypt_existing_fields(connection, provider=provider, initial_key_id=initial_key_id, upgrade=upgrade)
    for name in ("session_conversations", "events_sequence_window", "decisions_tool_rate_claims"):
        connection.execute(f"DROP INDEX {name}")
    _index(connection, "sessions", "session_conversations", ("tenant_id", "agent_id", "@conversation_digest"),
           where=f"WHERE {lookup_expression('conversation_digest')} IS NOT NULL")
    _index(connection, "events", "events_sequence_window",
           ("tenant_id", "agent_id", "@sequence_scope", "occurred_at DESC", "seq DESC", "sequence_steps"),
           where="WHERE sequence_steps>0")
    _index(connection, "decisions", "decisions_tool_rate_claims",
           ("tenant_id", "agent_id", "@rate_scope", "name", "claimed_at", "decision_id"),
           where=f"WHERE {lookup_expression('rate_scope')} IS NOT NULL AND claimed_at IS NOT NULL")
    for table, name, fields in (
        ("decisions", "decision_request_token", ("tenant_id", "agent_id", "session_id", "@request_id")),
        ("events", "event_dedup_token", ("tenant_id", "@dedup_key")),
        ("incidents", "incident_group_token", ("tenant_id", "@group_key")),
        ("memory_entries", "memory_entry_token", ("tenant_id", "agent_id", "session_id", "@namespace", "@item_key")),
        ("taint_scopes", "taint_scope_token", ("tenant_id", "agent_id", "scope_kind", "@scope_key")),
        ("tool_rate_counters", "tool_rate_token", ("tenant_id", "agent_id", "@scope_key", "tool_name")),
    ):
        _index(connection, table, name, fields, unique=True)
    register_live_views(connection, SENSITIVE_COLUMNS_V0011)
    register_ciphertext_guards(connection, SENSITIVE_COLUMNS_V0011)
    for operation in ("INSERT", "UPDATE OF provider,locator"):
        name = "storage_legacy_locator_" + operation.split()[0].lower()
        connection.execute(f"""CREATE TRIGGER {name} BEFORE {operation} ON credential_references
            WHEN length(NEW.locator)<={FIELD_OVERHEAD} OR
                 (NEW.provider='legacy_llm' AND
                  soc_open(NEW.tenant_id,'credential_references','locator',NEW.locator) IS NOT 'SOC_LLM_UPSTREAM_KEY')
            BEGIN SELECT RAISE(ABORT,'INVALID_LEGACY_CREDENTIAL_REFERENCE'); END""")
    SQLiteEncryption(connection, KeyCache(provider)).validate_keys()
    if verified_journal_identities(connection, encrypted=True) != audit_before:
        raise sqlite3.DatabaseError("MIGRATION_JOURNAL_CHANGED")
