import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path
from threading import Event
from .crypto import KeyCache
from .key_provider import INITIAL_LOCAL_KEY, KeyProvider, KeyUnavailable, LocalKeyProvider
from .ops_log import operational_error
from .audit import verify_journal
from .storage.migrations import run_migrations
from .storage.migrations.v0001 import SCHEMA  # Versionless fixture schema
from .storage.repository import Repository, SQLiteRepository, encrypted_schema
from .storage.sqlite import SQLiteConnections, SQLiteEncryption, cleanup_backfill, require_clean_backfill
from .storage.statements import Statement


class StoreUnavailable(RuntimeError):
    pass


class Database:
    def __init__(self, path: Path, *, key_provider: KeyProvider | None = None,
                 initial_key_id: str = INITIAL_LOCAL_KEY):
        self.path = Path(path)
        self.integrity_fault = Event()
        self.key_provider = key_provider if key_provider is not None else LocalKeyProvider.for_database(self.path)
        self.initial_key_id = initial_key_id
        self._key_cache = KeyCache(self.key_provider)
        self._encrypted = None
        self.memory_lifecycle = False
        self.circuit_breakers = False
        self.agent_inventory = False
        self._connections = None

    def _open(self, *, configure=True, shared=False):
        connection = sqlite3.connect(self.path, timeout=5, isolation_level=None, check_same_thread=not shared)
        try:
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("PRAGMA busy_timeout=5000")
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("PRAGMA temp_store=MEMORY")
            encryption = None
            if configure and (self._encrypted if self._encrypted is not None else encrypted_schema(connection)):
                if self._encrypted is None:
                    require_clean_backfill(connection)
                encryption = SQLiteEncryption(connection, self._key_cache)
            return connection, encryption
        except BaseException:
            connection.close()
            raise

    def connect(self, *, configure=True):
        return self._open(configure=configure)[0]

    @contextmanager
    def _lease(self, *, configure=True, reader=None):
        connections = self._connections
        if reader is not None and connections is not None and connections.driver is sqlite3.connect:
            with connections.lease(reader=reader) as connection:
                yield connection
        else:
            with closing(self.connect() if configure else self.connect(configure=False)) as connection:
                yield connection

    def initialize(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.read(configure=False) as connection:
            mode = connection.execute("PRAGMA journal_mode=WAL").fetchone()[0]
            if mode.lower() != "wal":
                raise StoreUnavailable("WAL_NOT_AVAILABLE")
            try:
                run_migrations(connection, key_provider=self.key_provider, initial_key_id=self.initial_key_id)
                encrypted = encrypted_schema(connection)
                if encrypted:
                    connection.execute("BEGIN")
                    SQLiteEncryption(connection, self._key_cache).validate_keys()
                    connection.rollback()
                    cleanup_backfill(connection)
                self._encrypted = encrypted
                self.memory_lifecycle = connection.execute(
                    "SELECT 1 FROM schema_migrations WHERE version='0013'"
                ).fetchone() is not None
                self.circuit_breakers = connection.execute(
                    "SELECT 1 FROM schema_migrations WHERE version='0014'"
                ).fetchone() is not None
                self.agent_inventory = connection.execute(
                    "SELECT 1 FROM schema_migrations WHERE version='0015'"
                ).fetchone() is not None
            except KeyUnavailable as exc:
                operational_error("STORAGE_KEY_OR_BACKFILL_UNAVAILABLE")
                raise StoreUnavailable(str(exc)) from None
            except sqlite3.Error:
                operational_error("SCHEMA_MIGRATION_FAILED")
                raise StoreUnavailable("AUDIT_WRITE_FAILED") from None
        with self.write_store() as repository:
            if verify_journal(repository)["status"] != "verified":
                operational_error("JOURNAL_INTEGRITY_FAILED")
                raise StoreUnavailable("AUDIT_WRITE_FAILED")
            repository.run_many(Statement.SEED_CATALOG, (
                ("SKU-100", "Demo studio light", 4000),
                ("SKU-200", "Demo tripod", 5500),
            ))

    @contextmanager
    def runtime_connections(self):
        """Reuse transaction connections during the worker lifespan."""
        if not self._encrypted:
            yield
            return
        connections = SQLiteConnections(self._open)
        self._connections = connections
        try:
            yield
        finally:
            if self._connections is connections:
                self._connections = None
            connections.close()

    @contextmanager
    def read_store(self) -> Iterator[Repository]:
        with self.read(reuse=True) as connection:
            connection.execute("PRAGMA query_only=ON")
            repository = SQLiteRepository(connection, encrypted=self._encrypted)
            repository.begin_snapshot()
            yield repository

    @contextmanager
    def write_store(self) -> Iterator[Repository]:
        with self.write(reuse=True) as connection:
            yield SQLiteRepository(connection, encrypted=self._encrypted)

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
    def read(self, *, configure=True, reuse=False):
        try:
            with self._lease(configure=configure, reader=True if reuse else None) as connection:
                yield connection
        except KeyUnavailable:
            operational_error("STORAGE_KEY_OR_BACKFILL_UNAVAILABLE")
            raise StoreUnavailable("STORE_READ_FAILED") from None
        except sqlite3.Error as exc:
            operational_error("STORE_READ_FAILED")
            raise StoreUnavailable("STORE_READ_FAILED") from exc

    @contextmanager
    def write(self, *, reuse=False):
        if self.integrity_fault.is_set():
            raise StoreUnavailable("AUDIT_WRITE_FAILED")
        try:
            with self._lease(reader=False if reuse else None) as connection:
                try:
                    connection.execute("BEGIN IMMEDIATE")
                    yield connection
                    if self.integrity_fault.is_set():
                        raise StoreUnavailable("AUDIT_WRITE_FAILED")
                    connection.commit()
                except BaseException:
                    if connection.in_transaction:
                        try:
                            connection.rollback()
                        except sqlite3.Error:
                            operational_error("STORE_ROLLBACK_FAILED")
                    raise
        except sqlite3.Error as exc:
            operational_error("AUDIT_OR_STORE_WRITE_FAILED")
            raise StoreUnavailable("AUDIT_WRITE_FAILED") from exc
