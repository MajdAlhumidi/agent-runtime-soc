"""Transaction-scoped storage interface and its SQLite implementation."""
import sqlite3
from collections.abc import Iterable, Iterator, Sequence
from typing import Any, Protocol

from .statements import Statement
from .tenant import current_tenant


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
    def __init__(self, connection: sqlite3.Connection):
        self._connection = connection
        self._tenant = current_tenant()

    def run(self, statement: Statement, params: tuple[Any, ...] = ()) -> sqlite3.Cursor:
        return self._connection.execute(statement.value, (self._tenant, *params))

    def run_many(self, statement: Statement, params: Iterable[tuple[Any, ...]]) -> None:
        self._connection.executemany(statement.value, ((self._tenant, *row) for row in params))

    def begin_snapshot(self) -> None:
        self._connection.execute("BEGIN")

    def probe(self) -> None:
        self._connection.execute("SELECT 1").fetchone()
