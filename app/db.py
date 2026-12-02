import sqlite3
from contextlib import contextmanager
from pathlib import Path
from threading import Event
from .ops_log import operational_error
from .audit import initialize_journal, verify_journal


class StoreUnavailable(RuntimeError):
    pass


OPERATOR_COLUMNS = """
    operator_id TEXT PRIMARY KEY, label TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('owner','analyst','responder','viewer','session_issuer')),
    secret_digest TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL, revoked_at REAL
"""

SCHEMA = f"""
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
    created_at REAL NOT NULL, expires_at REAL NOT NULL, conversation_digest TEXT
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
CREATE TABLE IF NOT EXISTS operator_credentials (
{OPERATOR_COLUMNS}
);
CREATE TABLE IF NOT EXISTS policy_changes (
    change_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL REFERENCES agents(agent_id),
    base_version INTEGER NOT NULL, base_digest TEXT NOT NULL,
    candidate_manifest TEXT NOT NULL, candidate_digest TEXT NOT NULL,
    source_version INTEGER, state TEXT NOT NULL CHECK(state IN ('draft','reviewed','rejected','activated')),
    created_by TEXT NOT NULL, created_at REAL NOT NULL,
    reviewed_by TEXT, reviewed_at REAL, activated_by TEXT, activated_at REAL, activated_version INTEGER,
    FOREIGN KEY(agent_id,base_version) REFERENCES policies(agent_id,version),
    FOREIGN KEY(agent_id,source_version) REFERENCES policies(agent_id,version)
);
CREATE INDEX IF NOT EXISTS policy_change_agent ON policy_changes(agent_id,created_at);
CREATE TABLE IF NOT EXISTS response_policies (
    agent_id TEXT PRIMARY KEY REFERENCES agents(agent_id), version INTEGER NOT NULL,
    policy_version INTEGER NOT NULL,
    mode TEXT NOT NULL CHECK(mode IN ('manual_review','freeze_on_budget_exhaustion')),
    approved_by TEXT NOT NULL, updated_at REAL NOT NULL,
    FOREIGN KEY(agent_id,policy_version) REFERENCES policies(agent_id,version)
);
CREATE TABLE IF NOT EXISTS response_actions (
    response_id TEXT PRIMARY KEY, triggering_event_id TEXT NOT NULL UNIQUE REFERENCES events(event_id),
    agent_id TEXT NOT NULL REFERENCES agents(agent_id), session_id TEXT NOT NULL REFERENCES sessions(session_id),
    decision_id TEXT NOT NULL UNIQUE REFERENCES decisions(decision_id),
    policy_version INTEGER NOT NULL, response_version INTEGER NOT NULL,
    action TEXT NOT NULL CHECK(action='freeze_session'), executed_at REAL NOT NULL,
    event_id TEXT NOT NULL UNIQUE REFERENCES events(event_id)
);
CREATE TABLE IF NOT EXISTS audit_integrity (
    seq INTEGER PRIMARY KEY REFERENCES events(seq), previous_digest TEXT NOT NULL, digest TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_checkpoint (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1), baseline_seq INTEGER NOT NULL,
    last_seq INTEGER NOT NULL, head_digest TEXT NOT NULL, initialized_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS event_type_agent ON events(event_type,agent_id,seq);
CREATE INDEX IF NOT EXISTS credentials_agent ON credentials(agent_id,expires_at);
"""


def migrate_session_operations(connection):
    columns = {row["name"] for row in connection.execute("PRAGMA table_info(sessions)")}
    if "conversation_digest" not in columns:
        connection.execute("ALTER TABLE sessions ADD COLUMN conversation_digest TEXT")
    connection.execute("""CREATE INDEX IF NOT EXISTS session_conversations
                          ON sessions(agent_id,conversation_digest) WHERE conversation_digest IS NOT NULL""")
    operator_schema = connection.execute(
        "SELECT sql FROM sqlite_schema WHERE name='operator_credentials' AND type='table'"
    ).fetchone()[0]
    if "'session_issuer'" not in operator_schema:
        connection.execute(f"CREATE TABLE operator_credentials_upgrade ({OPERATOR_COLUMNS})")
        connection.execute("""INSERT INTO operator_credentials_upgrade
                              SELECT operator_id,label,role,secret_digest,created_at,expires_at,revoked_at
                              FROM operator_credentials""")
        connection.execute("DROP TABLE operator_credentials")
        connection.execute("ALTER TABLE operator_credentials_upgrade RENAME TO operator_credentials")
    connection.execute("""CREATE TABLE IF NOT EXISTS session_issuer_agents (
        operator_id TEXT NOT NULL REFERENCES operator_credentials(operator_id),
        agent_id TEXT NOT NULL REFERENCES agents(agent_id),
        PRIMARY KEY(operator_id,agent_id)
    )""")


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
            connection.executescript(SCHEMA)
        with self.write() as connection:
            initialize_journal(connection)
            migrate_session_operations(connection)
            connection.executemany("INSERT OR IGNORE INTO mock_catalog(sku,title,price_cents) VALUES(?,?,?)", [
                ("SKU-100", "Demo studio light", 4000), ("SKU-200", "Demo tripod", 5500),
            ])

    def verify_integrity(self):
        """A confirmed inconsistency latches protected writes off until recovery."""
        try:
            with self.read() as connection:
                connection.execute("BEGIN")
                result = verify_journal(connection)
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
