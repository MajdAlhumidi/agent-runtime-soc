import sqlite3
from contextlib import contextmanager
from pathlib import Path
from .ops_log import operational_error


class StoreUnavailable(RuntimeError):
    pass


SCHEMA = """
CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY, name TEXT NOT NULL, framework TEXT NOT NULL,
    integrations TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('active','disabled')),
    policy_version INTEGER NOT NULL, created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS policies (
    agent_id TEXT NOT NULL REFERENCES agents(agent_id), version INTEGER NOT NULL,
    manifest TEXT NOT NULL, digest TEXT NOT NULL, created_at REAL NOT NULL,
    PRIMARY KEY(agent_id,version)
);
CREATE TABLE IF NOT EXISTS credentials (
    key_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL REFERENCES agents(agent_id),
    secret_digest TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL,
    revoked_at REAL
);
CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL REFERENCES agents(agent_id),
    task_id TEXT NOT NULL UNIQUE, approved_task TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('active','frozen','closed')),
    budget_limit INTEGER NOT NULL CHECK(budget_limit > 0),
    budget_used INTEGER NOT NULL DEFAULT 0 CHECK(budget_used >= 0 AND budget_used <= budget_limit),
    created_at REAL NOT NULL, expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS decisions (
    decision_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL REFERENCES agents(agent_id),
    session_id TEXT NOT NULL REFERENCES sessions(session_id), task_id TEXT NOT NULL,
    request_id TEXT NOT NULL, fingerprint TEXT NOT NULL, policy_version INTEGER NOT NULL,
    kind TEXT NOT NULL, name TEXT NOT NULL, target TEXT NOT NULL,
    review_json TEXT NOT NULL, decision TEXT NOT NULL, reason_code TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('pending','denied','reserved','claimed','succeeded','failed','unknown')),
    cost_units INTEGER NOT NULL DEFAULT 0 CHECK(cost_units >= 0),
    approval_id TEXT, claimed_at REAL, created_at REAL NOT NULL, updated_at REAL NOT NULL,
    UNIQUE(agent_id,session_id,request_id)
);
CREATE TABLE IF NOT EXISTS approvals (
    approval_id TEXT PRIMARY KEY, decision_id TEXT NOT NULL REFERENCES decisions(decision_id),
    fingerprint TEXT NOT NULL, policy_version INTEGER NOT NULL,
    approved_by TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL,
    consumed_at REAL
);
CREATE INDEX IF NOT EXISTS approval_lookup ON approvals(decision_id,expires_at);
CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL UNIQUE,
    dedup_key TEXT UNIQUE, occurred_at REAL NOT NULL, event_type TEXT NOT NULL,
    agent_id TEXT, session_id TEXT, decision_id TEXT, payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS event_session ON events(session_id,seq);
CREATE INDEX IF NOT EXISTS event_decision ON events(decision_id,seq);
CREATE TABLE IF NOT EXISTS outcomes (
    decision_id TEXT PRIMARY KEY REFERENCES decisions(decision_id),
    request_id TEXT NOT NULL, status TEXT NOT NULL, payload TEXT NOT NULL,
    safe_result TEXT, completed_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS mock_catalog (
    sku TEXT PRIMARY KEY, title TEXT NOT NULL, price_cents INTEGER NOT NULL,
    discount_percentage INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS mock_tool_runs (
    decision_id TEXT PRIMARY KEY REFERENCES decisions(decision_id), name TEXT NOT NULL,
    completed_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS memory_entries (
    agent_id TEXT NOT NULL REFERENCES agents(agent_id), session_id TEXT NOT NULL REFERENCES sessions(session_id),
    namespace TEXT NOT NULL, item_key TEXT NOT NULL, value TEXT NOT NULL,
    classification TEXT NOT NULL, provenance_id TEXT NOT NULL, updated_at REAL NOT NULL,
    PRIMARY KEY(agent_id,session_id,namespace,item_key)
);
CREATE TABLE IF NOT EXISTS detector_state (name TEXT PRIMARY KEY, cursor INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY, group_key TEXT NOT NULL UNIQUE,
    agent_id TEXT, session_id TEXT, task_id TEXT,
    opened_at REAL NOT NULL, updated_at REAL NOT NULL,
    status TEXT NOT NULL DEFAULT 'open', risk_score INTEGER NOT NULL DEFAULT 0,
    confidence REAL NOT NULL DEFAULT 0, response_policy TEXT NOT NULL DEFAULT 'REVIEW_REQUIRED'
);
CREATE TABLE IF NOT EXISTS incident_evidence (
    incident_id TEXT NOT NULL REFERENCES incidents(incident_id),
    event_id TEXT NOT NULL REFERENCES events(event_id), signal TEXT NOT NULL,
    contribution INTEGER NOT NULL, confidence REAL NOT NULL, explanation TEXT NOT NULL,
    PRIMARY KEY(incident_id,event_id)
);
"""


class Database:
    def __init__(self, path: Path):
        self.path = Path(path)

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
            connection.executescript(SCHEMA)
        with self.write() as connection:
            connection.executemany("INSERT OR IGNORE INTO mock_catalog(sku,title,price_cents) VALUES(?,?,?)", [
                ("SKU-100", "Demo studio light", 4000), ("SKU-200", "Demo tripod", 5500),
            ])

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
            connection = self.connect()
            connection.execute("BEGIN IMMEDIATE")
            yield connection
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
