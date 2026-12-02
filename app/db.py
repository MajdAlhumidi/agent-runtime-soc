import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from threading import Event
from .ops_log import operational_error
from .audit import verify_journal
from .storage.migrations import run_migrations
from .storage.migrations.v0001 import SCHEMA  # Versionless fixture schema
from .storage.repository import Repository, SQLiteRepository
from .storage.statements import Statement


class StoreUnavailable(RuntimeError):
    pass


class Database:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.integrity_fault = Event()

    def connect(self):
        connection = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=5000")
        connection.execute("PRAGMA synchronous=FULL")
        return connection

    def initialize(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.read() as connection:
            mode = connection.execute("PRAGMA journal_mode=WAL").fetchone()[0]
            if mode.lower() != "wal":
                raise StoreUnavailable("WAL_NOT_AVAILABLE")
            try:
                run_migrations(connection)
            except sqlite3.Error as exc:
                operational_error("SCHEMA_MIGRATION_FAILED")
                raise StoreUnavailable("AUDIT_WRITE_FAILED") from exc
        with self.write_store() as repository:
            if verify_journal(repository)["status"] != "verified":
                operational_error("JOURNAL_INTEGRITY_FAILED")
                raise StoreUnavailable("AUDIT_WRITE_FAILED")
            repository.run_many(Statement.SEED_CATALOG, (
                ("SKU-100", "Demo studio light", 4000),
                ("SKU-200", "Demo tripod", 5500),
            ))

    @contextmanager
    def read_store(self) -> Iterator[Repository]:
        with self.read() as connection:
            connection.execute("PRAGMA query_only=ON")
            yield SQLiteRepository(connection)

    @contextmanager
    def write_store(self) -> Iterator[Repository]:
        with self.write() as connection:
            yield SQLiteRepository(connection)

    def verify_integrity(self):
        """A confirmed inconsistency latches protected writes off until recovery."""
        try:
            with self.read_store() as repository:
                repository.begin_snapshot()
                result = verify_journal(repository)
        except StoreUnavailable:
            self.integrity_fault.set()
            operational_error("JOURNAL_VERIFICATION_UNAVAILABLE")
            raise
        if result["status"] != "verified":
            self.integrity_fault.set()
            operational_error("JOURNAL_INTEGRITY_FAILED")
        return {**result,"writes_blocked":self.integrity_fault.is_set()}

    @contextmanager
    def read(self):
        connection = None
        try:
            connection = self.connect()
            yield connection
        except sqlite3.Error as exc:
            operational_error("STORE_READ_FAILED")
            raise StoreUnavailable("STORE_READ_FAILED") from exc
        finally:
            if connection is not None:
                connection.close()

    @contextmanager
    def write(self):
        connection = None
        try:
            if self.integrity_fault.is_set():
                raise StoreUnavailable("AUDIT_WRITE_FAILED")
            connection = self.connect()
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            if self.integrity_fault.is_set():
                raise StoreUnavailable("AUDIT_WRITE_FAILED")
            connection.commit()
        except BaseException as exc:
            if connection is not None and connection.in_transaction:
                try:
                    connection.rollback()
                except sqlite3.Error:
                    operational_error("STORE_ROLLBACK_FAILED")
            if isinstance(exc, sqlite3.Error):
                operational_error("AUDIT_OR_STORE_WRITE_FAILED")
                raise StoreUnavailable("AUDIT_WRITE_FAILED") from exc
            raise
        finally:
            if connection is not None:
                connection.close()
