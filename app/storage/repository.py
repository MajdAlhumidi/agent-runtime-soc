"""Transaction-scoped storage interface and its SQLite implementation."""
import re
import sqlite3
from collections.abc import Iterable, Iterator, Sequence
from typing import Any, Protocol

from .statements import Statement
from .tenant import current_tenant


def encrypted_schema(connection: sqlite3.Connection) -> bool:
    if connection.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='storage_keys'").fetchone():
        return True
    ledger = connection.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='schema_migrations'").fetchone()
    if ledger and connection.execute("SELECT 1 FROM schema_migrations WHERE version='0011'").fetchone():
        raise sqlite3.DatabaseError("STORAGE_KEYS_TABLE_MISSING")
    return False


# Historical migrations and audit verification still read the pre-0011 layout.
# These substitutions are applied at import time to the static repository SQL.
_SEAL_OR_TOKEN = re.compile(r"soc_(?:seal|token)\(\?1,'[a-z_]+','[a-z_]+',(\?\d+|'demo_memory')\)")
_LOOKUP = re.compile(r"substr\(([a-z_.]+),22,32\)")


def _legacy_sql(sql):
    sql = sql.replace("soc_read_", "")
    sql = sql.replace("soc_open(m.tenant_id,'memory_entries','value',m.value) AS value", "m.value")
    sql = sql.replace("soc_token(?1,'taint_scopes','scope_key',COALESCE(s.conversation_digest,s.session_id))",
                      "COALESCE(s.conversation_digest,s.session_id)")
    return _LOOKUP.sub(r"\1", _SEAL_OR_TOKEN.sub(r"\1", sql))


_LEGACY_SQL = {statement: _legacy_sql(statement.value) for statement in Statement}


class Row(Protocol):
    def __getitem__(self, column: str | int) -> Any: ...

    def keys(self) -> Sequence[str]: ...


class Rows(Protocol):
    @property
    def rowcount(self) -> int: ...

    def fetchone(self) -> Row | None: ...

    def fetchall(self) -> Sequence[Row]: ...

    def __iter__(self) -> Iterator[Row]: ...


class Repository(Protocol):
    """Operations on the caller's current transaction."""

    def run(self, statement: Statement, params: tuple[Any, ...] = ()) -> Rows: ...

    def run_many(self, statement: Statement, params: Iterable[tuple[Any, ...]]) -> None: ...

    def begin_snapshot(self) -> None: ...

    def probe(self) -> None: ...


class SQLiteRepository:
    def __init__(self, connection: sqlite3.Connection, *, encrypted=None, tenant_id=None):
        self._connection = connection
        self._tenant = current_tenant() if tenant_id is None else tenant_id
        self._encrypted = encrypted_schema(connection) if encrypted is None else encrypted

    def _sql(self, statement: Statement) -> str:
        return statement.value if self._encrypted else _LEGACY_SQL[statement]

    def run(self, statement: Statement, params: tuple[Any, ...] = ()) -> sqlite3.Cursor:
        return self._connection.execute(self._sql(statement), (self._tenant, *params))

    def run_many(self, statement: Statement, params: Iterable[tuple[Any, ...]]) -> None:
        self._connection.executemany(self._sql(statement), ((self._tenant, *row) for row in params))

    def begin_snapshot(self) -> None:
        if not self._connection.in_transaction:
            self._connection.execute("BEGIN")

    def probe(self) -> None:
        self._connection.execute("SELECT 1").fetchone()
