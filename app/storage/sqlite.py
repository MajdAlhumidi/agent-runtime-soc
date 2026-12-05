"""SQLite field encryption and tenant key metadata within a database snapshot."""
from contextlib import contextmanager, nullcontext
from pathlib import Path
import sqlite3
from threading import Lock

from ..crypto import FIELD_OVERHEAD, FIELD_V1, TOKEN_BYTES, TOKEN_START, DataKeys, KeyCache, WrappedKeys
from ..key_provider import INITIAL_LOCAL_KEY, KeyUnavailable, LocalKeyProvider, validate_key_id
from .sensitive_columns import SENSITIVE_COLUMNS, SENSITIVE_COLUMNS_V0011
from .tenant import DEFAULT_TENANT


# Only equality lookups backed by database indexes expose a keyed token.
LOOKUP_COLUMNS = {
    "circuit_breaker_counters": {"scope_key", "signature"},
    "circuit_breaker_states": {"scope_key"},
    "decisions": {"request_id", "rate_scope"},
    "events": {"dedup_key", "sequence_scope"},
    "incidents": {"group_key"},
    "memory_entries": {"namespace", "item_key"},
    "sessions": {"conversation_digest"},
    "taint_scopes": {"scope_key"},
    "tool_rate_counters": {"scope_key"},
}

_IMMUTABLE_UPDATE_TRIGGERS = (
    "policy_version_no_update", "policy_change_candidate_immutable",
    "mcp_servers_no_update", "mcp_tool_versions_no_update", "mcp_pin_candidate_immutable",
)

_KEY_COLUMNS = "tenant_id,generation,key_id,wrapped,wrap_version"


def configured_provider(connection):
    path = connection.execute("PRAGMA database_list").fetchone()[2]
    if not path:
        raise KeyUnavailable("DATA_KEY_PROVIDER_REQUIRED")
    return LocalKeyProvider.for_database(Path(path))


def lookup_expression(column):
    return f"substr({column},{TOKEN_START + 1},{TOKEN_BYTES})"


def _indexed(table, column):
    return column in LOOKUP_COLUMNS.get(table, ())


def insert_keys(connection, metadata, *, cleanup=False):
    connection.execute(f"INSERT INTO storage_keys({_KEY_COLUMNS},cleanup_pending) VALUES(?,?,?,?,?,?)",
                       (metadata.tenant_id, metadata.generation, metadata.key_id, metadata.wrapped,
                        metadata.wrap_version, int(cleanup)))


def key_rows(connection):
    return list(connection.execute(f"SELECT {_KEY_COLUMNS} FROM storage_keys ORDER BY tenant_id"))


class SQLiteEncryption:
    """One set of key metadata per tenant per connection transaction."""

    def __init__(self, connection, cache: KeyCache):
        self.connection = connection
        self.cache = cache
        self._keys = {}
        connection.create_function("soc_seal", 4, self._sqlite(self.seal))
        connection.create_function("soc_open", 4, self._sqlite(self.open), deterministic=True)
        connection.create_function("soc_token", 4, self._sqlite(self.token), deterministic=True)

    def _sqlite(self, operation):
        def invoke(*args):
            try:
                return operation(*args)
            except (KeyUnavailable, UnicodeError):
                raise sqlite3.OperationalError("STORAGE_ENCRYPTION_FAILED") from None
        return invoke

    def keys(self, tenant):
        keys = self._keys.get(tenant)
        if keys is None:
            row = self.connection.execute(f"SELECT {_KEY_COLUMNS} FROM storage_keys WHERE tenant_id=?", (tenant,)).fetchone()
            if row is None:
                raise KeyUnavailable("TENANT_DATA_KEYS_MISSING")
            keys = self.cache.get(WrappedKeys(*row))
            self._keys[tenant] = keys
        return keys

    def clear_snapshot(self):
        self._keys.clear()

    def seal(self, tenant, table, column, value):
        if value is None:
            return None
        return self.keys(tenant).seal(tenant, table, column, value, indexed=_indexed(table, column))

    def open(self, tenant, table, column, value):
        if value is None:
            return None
        return self.keys(tenant).open(tenant, table, column, value)

    def token(self, tenant, table, column, value):
        if value is None:
            return None
        return self.keys(tenant).token(tenant, table, column, value)

    def validate_keys(self):
        rows = key_rows(self.connection)
        if not any(row[0] == DEFAULT_TENANT for row in rows):
            raise KeyUnavailable("TENANT_DATA_KEYS_MISSING")
        for row in rows:
            self.keys(row[0])


class SQLiteConnections:
    """Keep a bounded set of idle connections for the running worker.

    Each lease uses one connection exclusively and ends its snapshot before reuse.
    Reader and writer connections have independent pools.
    """

    def __init__(self, open_connection):
        self._open = open_connection
        self.driver = sqlite3.connect
        self._lock = Lock()
        self._idle = {True: [], False: []}

    @contextmanager
    def lease(self, *, reader):
        with self._lock:
            available = self._idle[reader] if self._idle is not None else []
            entry = available.pop() if available else None
        connection, encryption = entry if entry is not None else self._open(shared=True)
        reusable = False
        try:
            yield connection
            if connection.in_transaction:
                connection.rollback()
            encryption.clear_snapshot()
            with self._lock:
                if self._idle is not None and len(self._idle[reader]) < 4:
                    self._idle[reader].append((connection, encryption))
                    reusable = True
        finally:
            if not reusable:
                connection.close()

    def close(self):
        with self._lock:
            idle, self._idle = self._idle, None
        for bucket in idle.values():
            for connection, _ in bucket:
                connection.close()


def register_live_views(connection, registry):
    """Project the original SQL row shape with authenticated plaintext fields."""
    for table, protected in registry.items():
        columns = [row["name"] for row in connection.execute(f"PRAGMA table_info({table})")]
        if not protected <= set(columns):
            raise sqlite3.DatabaseError("SENSITIVE_COLUMN_MISSING")
        projection = ",".join(
            f"soc_open(tenant_id,'{table}','{column}',{column}) AS {column}" if column in protected else column
            for column in columns
        )
        connection.execute(f"CREATE VIEW soc_read_{table} AS SELECT {projection} FROM {table}")


def register_ciphertext_guards(connection, registry):
    """Prevent a missed repository write from persisting an unsealed field."""
    for table, protected in registry.items():
        invalid = " OR ".join(
            f"(NEW.{column} IS NOT NULL AND (typeof(NEW.{column})!='blob' "
            f"OR length(NEW.{column})<{FIELD_OVERHEAD} OR substr(NEW.{column},1,{len(FIELD_V1)})!=X'{FIELD_V1.hex()}'))"
            for column in sorted(protected)
        )
        for event, operation in (("insert", "INSERT"), ("update", "UPDATE OF " + ",".join(sorted(protected)))):
            connection.execute(f"""CREATE TRIGGER storage_{table}_sealed_{event} BEFORE {operation}
                ON {table} WHEN {invalid} BEGIN SELECT RAISE(ABORT,'FIELD_ENVELOPE_REQUIRED'); END""")


@contextmanager
def maintenance_updates(connection, *, rotating=False):
    """Permit representation-only updates. Restored guards commit with the data."""
    if not connection.in_transaction:
        raise sqlite3.DatabaseError("WRITE_TRANSACTION_REQUIRED")
    guards = []
    names = _IMMUTABLE_UPDATE_TRIGGERS + (("storage_legacy_locator_update",) if rotating else ())
    if rotating and connection.execute("SELECT 1 FROM schema_migrations WHERE version='0012'").fetchone():
        names += ("delegation_grant_no_update", "delegation_decision_binding_once")
    for name in names:
        row = connection.execute("SELECT sql FROM sqlite_schema WHERE type='trigger' AND name=?", (name,)).fetchone()
        if row is None:
            raise sqlite3.DatabaseError("IMMUTABILITY_TRIGGER_MISSING")
        guards.append(row[0])
        connection.execute(f"DROP TRIGGER {name}")
    yield
    for sql in guards:
        connection.execute(sql)


def rewrite_fields(connection, tenant, new_keys, old_keys=None, *, registry=SENSITIVE_COLUMNS):
    """Stream each table by rowid and change only representation within the caller's transaction."""
    for table, protected in registry.items():
        columns = sorted(protected)
        projection = ",".join(columns)
        assignments = ",".join(f"{column}=?" for column in columns)
        selected = connection.execute(f"""SELECT rowid,{projection} FROM {table}
            WHERE tenant_id=? ORDER BY rowid""", (tenant,))
        changed = 0
        for row in selected:
            rowid, *values = row
            if all(value is None for value in values):
                continue
            envelopes = []
            for column, value in zip(columns, values):
                if value is None:
                    envelopes.append(None)
                    continue
                if old_keys is not None:
                    value = old_keys.open(tenant, table, column, value)
                envelopes.append(new_keys.seal(tenant, table, column, value, indexed=_indexed(table, column)))
            connection.execute(f"UPDATE {table} SET {assignments} WHERE rowid=? AND tenant_id=?",
                               (*envelopes, rowid, tenant))
            changed += 1
        if changed and old_keys is None:
            # Legacy values may have occupied pages SQLite already marked free.
            connection.execute("UPDATE storage_keys SET cleanup_pending=1 WHERE tenant_id=?", (tenant,))


def encrypt_existing_fields(connection, *, provider=None, initial_key_id=INITIAL_LOCAL_KEY, upgrade=True):
    provider = provider if provider is not None else configured_provider(connection)
    if isinstance(provider, LocalKeyProvider):
        provider.provision(initial_key_id)
    tenants = {DEFAULT_TENANT}
    for table in SENSITIVE_COLUMNS_V0011:
        tenants.update(row[0] for row in connection.execute(f"SELECT DISTINCT tenant_id FROM {table}"))
    with maintenance_updates(connection):
        for tenant in sorted(tenants):
            keys = DataKeys.generate()
            metadata = keys.wrap(provider, tenant, initial_key_id)
            insert_keys(connection, metadata, cleanup=upgrade and tenant == DEFAULT_TENANT)
            rewrite_fields(connection, tenant, keys, registry=SENSITIVE_COLUMNS_V0011)


def cleanup_backfill(connection):
    """Retry committed plaintext cleanup after a crash or an outstanding WAL reader."""
    if connection.execute("SELECT 1 FROM storage_keys WHERE cleanup_pending=1 LIMIT 1").fetchone() is None:
        return
    connection.execute("PRAGMA secure_delete=ON")
    connection.execute("VACUUM")
    if connection.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0] != 0:
        raise KeyUnavailable("PLAINTEXT_WAL_CLEANUP_PENDING")
    connection.execute("UPDATE storage_keys SET cleanup_pending=0 WHERE cleanup_pending=1")


def require_clean_backfill(connection):
    if connection.execute("SELECT 1 FROM storage_keys WHERE cleanup_pending=1 LIMIT 1").fetchone():
        raise KeyUnavailable("PLAINTEXT_WAL_CLEANUP_PENDING")


def verified_journal_identities(connection, *, encrypted):
    # Audit imports the storage repository, so resolve the verifier after startup imports.
    from ..audit import verify_journal
    from .repository import SQLiteRepository

    tenants = [row[0] for row in connection.execute("SELECT tenant_id FROM audit_checkpoint ORDER BY tenant_id")]
    if DEFAULT_TENANT not in tenants:
        raise sqlite3.DatabaseError("KEY_MAINTENANCE_JOURNAL_FAILED")
    result = []
    for tenant in tenants:
        report = verify_journal(SQLiteRepository(connection, encrypted=encrypted, tenant_id=tenant))
        if report["status"] != "verified":
            raise sqlite3.DatabaseError("KEY_MAINTENANCE_JOURNAL_FAILED")
        result.append(tuple(report[key] for key in ("last_seq", "head_digest", "checked_events")))
    return result


def rotate_keys(connection, provider, *, mode, target, operation_id, create_key=False):
    """Apply one complete, journal-verified rotation under BEGIN IMMEDIATE."""
    if not connection.in_transaction:
        raise sqlite3.DatabaseError("WRITE_TRANSACTION_REQUIRED")
    validate_key_id(operation_id)
    validate_key_id(target)
    if mode not in {"rewrap", "reencrypt"}:
        raise KeyUnavailable("INVALID_KEY_ROTATION_MODE")
    require_clean_backfill(connection)
    encryption = SQLiteEncryption(connection, KeyCache(provider))
    encryption.validate_keys()
    prior = connection.execute("""SELECT key_id,mode FROM storage_key_rotations
        WHERE tenant_id=? AND operation_id=?""", (DEFAULT_TENANT, operation_id)).fetchone()
    if prior:
        if tuple(prior) != (target, mode):
            raise KeyUnavailable("ROTATION_OPERATION_CONFLICT")
        return {"status": "unchanged", "operation_id": operation_id, "mode": mode, "key_id": target}
    if create_key:
        if not isinstance(provider, LocalKeyProvider):
            raise KeyUnavailable("LOCAL_KEY_PROVIDER_REQUIRED")
        provider.provision(target)

    before = verified_journal_identities(connection, encrypted=True)
    with maintenance_updates(connection, rotating=True) if mode == "reencrypt" else nullcontext():
        for row in key_rows(connection):
            tenant = row[0]
            previous = encryption.keys(tenant)
            keys = DataKeys.generate() if mode == "reencrypt" else previous
            metadata = keys.wrap(provider, tenant, target)
            if mode == "reencrypt":
                rewrite_fields(connection, tenant, keys, previous)
            connection.execute("""UPDATE storage_keys SET generation=?,key_id=?,wrapped=?,wrap_version=?
                WHERE tenant_id=?""", (metadata.generation, metadata.key_id, metadata.wrapped, metadata.wrap_version, tenant))
            connection.execute("""INSERT INTO storage_key_rotations(tenant_id,operation_id,key_id,mode)
                VALUES(?,?,?,?)""", (tenant, operation_id, target, mode))

    SQLiteEncryption(connection, KeyCache(provider)).validate_keys()
    if verified_journal_identities(connection, encrypted=True) != before:
        raise sqlite3.DatabaseError("KEY_MAINTENANCE_JOURNAL_CHANGED")
    return {"status": "rotated", "operation_id": operation_id, "mode": mode, "key_id": target}
