"""Rebuild the versionless domain schema as tenant-owned tables."""
import hashlib
import json
import sqlite3

from ...audit import verify_journal
from ..tenant import DEFAULT_TENANT


TABLES = {
    "agents": """
        agent_id TEXT NOT NULL, name TEXT NOT NULL, framework TEXT NOT NULL,
        integrations TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('active','disabled')),
        policy_version INTEGER NOT NULL, created_at REAL NOT NULL,
        PRIMARY KEY(tenant_id, agent_id)
    """,
    "policies": """
        agent_id TEXT NOT NULL, version INTEGER NOT NULL,
        manifest TEXT NOT NULL, digest TEXT NOT NULL, created_at REAL NOT NULL,
        PRIMARY KEY(tenant_id, agent_id, version),
        FOREIGN KEY(tenant_id, agent_id) REFERENCES agents(tenant_id, agent_id)
    """,
    "credentials": """
        key_id TEXT NOT NULL, agent_id TEXT NOT NULL,
        secret_digest TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL,
        revoked_at REAL, PRIMARY KEY(tenant_id, key_id),
        FOREIGN KEY(tenant_id, agent_id) REFERENCES agents(tenant_id, agent_id)
    """,
    "sessions": """
        session_id TEXT NOT NULL, agent_id TEXT NOT NULL, task_id TEXT NOT NULL, approved_task TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('active','frozen','closed')),
        budget_limit INTEGER NOT NULL CHECK(budget_limit > 0),
        budget_used INTEGER NOT NULL DEFAULT 0 CHECK(budget_used >= 0 AND budget_used <= budget_limit),
        created_at REAL NOT NULL, expires_at REAL NOT NULL, conversation_digest TEXT,
        PRIMARY KEY(tenant_id, session_id), UNIQUE(tenant_id, task_id),
        FOREIGN KEY(tenant_id, agent_id) REFERENCES agents(tenant_id, agent_id)
    """,
    "decisions": """
        decision_id TEXT NOT NULL, agent_id TEXT NOT NULL, session_id TEXT NOT NULL, task_id TEXT NOT NULL,
        request_id TEXT NOT NULL, fingerprint TEXT NOT NULL, policy_version INTEGER NOT NULL,
        kind TEXT NOT NULL, name TEXT NOT NULL, target TEXT NOT NULL,
        review_json TEXT NOT NULL, decision TEXT NOT NULL, reason_code TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('pending','denied','reserved','claimed','succeeded','failed','unknown')),
        cost_units INTEGER NOT NULL DEFAULT 0 CHECK(cost_units >= 0),
        approval_id TEXT, claimed_at REAL, created_at REAL NOT NULL, updated_at REAL NOT NULL,
        PRIMARY KEY(tenant_id, decision_id), UNIQUE(tenant_id, agent_id, session_id, request_id),
        FOREIGN KEY(tenant_id, agent_id) REFERENCES agents(tenant_id, agent_id),
        FOREIGN KEY(tenant_id, session_id) REFERENCES sessions(tenant_id, session_id)
    """,
    "approvals": """
        approval_id TEXT NOT NULL, decision_id TEXT NOT NULL,
        fingerprint TEXT NOT NULL, policy_version INTEGER NOT NULL, approved_by TEXT NOT NULL,
        created_at REAL NOT NULL, expires_at REAL NOT NULL, consumed_at REAL,
        PRIMARY KEY(tenant_id, approval_id),
        FOREIGN KEY(tenant_id, decision_id) REFERENCES decisions(tenant_id, decision_id)
    """,
    "events": """
        seq INTEGER NOT NULL, event_id TEXT NOT NULL, dedup_key TEXT, occurred_at REAL NOT NULL,
        event_type TEXT NOT NULL, agent_id TEXT, session_id TEXT, decision_id TEXT, payload TEXT NOT NULL,
        PRIMARY KEY(tenant_id, seq), UNIQUE(tenant_id, event_id), UNIQUE(tenant_id, dedup_key)
    """,
    "outcomes": """
        decision_id TEXT NOT NULL, request_id TEXT NOT NULL, status TEXT NOT NULL,
        payload TEXT NOT NULL, safe_result TEXT, completed_at REAL NOT NULL,
        PRIMARY KEY(tenant_id, decision_id),
        FOREIGN KEY(tenant_id, decision_id) REFERENCES decisions(tenant_id, decision_id)
    """,
    "mock_catalog": """
        sku TEXT NOT NULL, title TEXT NOT NULL, price_cents INTEGER NOT NULL,
        discount_percentage INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(tenant_id, sku)
    """,
    "mock_tool_runs": """
        decision_id TEXT NOT NULL, name TEXT NOT NULL, completed_at REAL NOT NULL,
        PRIMARY KEY(tenant_id, decision_id),
        FOREIGN KEY(tenant_id, decision_id) REFERENCES decisions(tenant_id, decision_id)
    """,
    "memory_entries": """
        agent_id TEXT NOT NULL, session_id TEXT NOT NULL, namespace TEXT NOT NULL,
        item_key TEXT NOT NULL, value TEXT NOT NULL, classification TEXT NOT NULL,
        provenance_id TEXT NOT NULL, updated_at REAL NOT NULL,
        PRIMARY KEY(tenant_id, agent_id, session_id, namespace, item_key),
        FOREIGN KEY(tenant_id, agent_id) REFERENCES agents(tenant_id, agent_id),
        FOREIGN KEY(tenant_id, session_id) REFERENCES sessions(tenant_id, session_id)
    """,
    "detector_state": """
        name TEXT NOT NULL, cursor INTEGER NOT NULL, PRIMARY KEY(tenant_id, name)
    """,
    "incidents": """
        incident_id TEXT NOT NULL, group_key TEXT NOT NULL,
        agent_id TEXT, session_id TEXT, task_id TEXT,
        opened_at REAL NOT NULL, updated_at REAL NOT NULL,
        status TEXT NOT NULL DEFAULT 'open', risk_score INTEGER NOT NULL DEFAULT 0,
        confidence REAL NOT NULL DEFAULT 0, response_policy TEXT NOT NULL DEFAULT 'REVIEW_REQUIRED',
        PRIMARY KEY(tenant_id, incident_id), UNIQUE(tenant_id, group_key)
    """,
    "incident_evidence": """
        incident_id TEXT NOT NULL, event_id TEXT NOT NULL, signal TEXT NOT NULL,
        contribution INTEGER NOT NULL, confidence REAL NOT NULL, explanation TEXT NOT NULL,
        PRIMARY KEY(tenant_id, incident_id, event_id),
        FOREIGN KEY(tenant_id, incident_id) REFERENCES incidents(tenant_id, incident_id),
        FOREIGN KEY(tenant_id, event_id) REFERENCES events(tenant_id, event_id)
    """,
    "operator_credentials": """
        operator_id TEXT NOT NULL, label TEXT NOT NULL,
        role TEXT NOT NULL CHECK(role IN ('owner','analyst','responder','viewer','session_issuer')),
        secret_digest TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL, revoked_at REAL,
        PRIMARY KEY(tenant_id, operator_id)
    """,
    "policy_changes": """
        change_id TEXT NOT NULL, agent_id TEXT NOT NULL, base_version INTEGER NOT NULL, base_digest TEXT NOT NULL,
        candidate_manifest TEXT NOT NULL, candidate_digest TEXT NOT NULL, source_version INTEGER,
        state TEXT NOT NULL CHECK(state IN ('draft','reviewed','rejected','activated')),
        created_by TEXT NOT NULL, created_at REAL NOT NULL,
        reviewed_by TEXT, reviewed_at REAL, activated_by TEXT, activated_at REAL, activated_version INTEGER,
        PRIMARY KEY(tenant_id, change_id),
        FOREIGN KEY(tenant_id, agent_id) REFERENCES agents(tenant_id, agent_id),
        FOREIGN KEY(tenant_id, agent_id, base_version) REFERENCES policies(tenant_id, agent_id, version),
        FOREIGN KEY(tenant_id, agent_id, source_version) REFERENCES policies(tenant_id, agent_id, version)
    """,
    "response_policies": """
        agent_id TEXT NOT NULL, version INTEGER NOT NULL, policy_version INTEGER NOT NULL,
        mode TEXT NOT NULL CHECK(mode IN ('manual_review','freeze_on_budget_exhaustion')),
        approved_by TEXT NOT NULL, updated_at REAL NOT NULL, PRIMARY KEY(tenant_id, agent_id),
        FOREIGN KEY(tenant_id, agent_id) REFERENCES agents(tenant_id, agent_id),
        FOREIGN KEY(tenant_id, agent_id, policy_version) REFERENCES policies(tenant_id, agent_id, version)
    """,
    "response_actions": """
        response_id TEXT NOT NULL, triggering_event_id TEXT NOT NULL, agent_id TEXT NOT NULL,
        session_id TEXT NOT NULL, decision_id TEXT NOT NULL, policy_version INTEGER NOT NULL,
        response_version INTEGER NOT NULL, action TEXT NOT NULL CHECK(action='freeze_session'),
        executed_at REAL NOT NULL, event_id TEXT NOT NULL,
        PRIMARY KEY(tenant_id, response_id), UNIQUE(tenant_id, triggering_event_id),
        UNIQUE(tenant_id, decision_id), UNIQUE(tenant_id, event_id),
        FOREIGN KEY(tenant_id, triggering_event_id) REFERENCES events(tenant_id, event_id),
        FOREIGN KEY(tenant_id, agent_id) REFERENCES agents(tenant_id, agent_id),
        FOREIGN KEY(tenant_id, session_id) REFERENCES sessions(tenant_id, session_id),
        FOREIGN KEY(tenant_id, decision_id) REFERENCES decisions(tenant_id, decision_id),
        FOREIGN KEY(tenant_id, event_id) REFERENCES events(tenant_id, event_id)
    """,
    "audit_integrity": """
        seq INTEGER NOT NULL, previous_digest TEXT NOT NULL, digest TEXT NOT NULL,
        PRIMARY KEY(tenant_id, seq), FOREIGN KEY(tenant_id, seq) REFERENCES events(tenant_id, seq)
    """,
    "audit_checkpoint": """
        singleton INTEGER NOT NULL CHECK(singleton=1), baseline_seq INTEGER NOT NULL,
        last_seq INTEGER NOT NULL, head_digest TEXT NOT NULL, initialized_at REAL NOT NULL,
        sequence_floor INTEGER NOT NULL DEFAULT 0 CHECK(sequence_floor >= 0),
        PRIMARY KEY(tenant_id, singleton)
    """,
    "session_issuer_agents": """
        operator_id TEXT NOT NULL, agent_id TEXT NOT NULL, PRIMARY KEY(tenant_id, operator_id, agent_id),
        FOREIGN KEY(tenant_id, operator_id) REFERENCES operator_credentials(tenant_id, operator_id),
        FOREIGN KEY(tenant_id, agent_id) REFERENCES agents(tenant_id, agent_id)
    """,
}

INDEXES = (
    "CREATE INDEX approval_lookup ON approvals(tenant_id, decision_id, expires_at)",
    "CREATE INDEX event_session ON events(tenant_id, session_id, seq)",
    "CREATE INDEX event_decision ON events(tenant_id, decision_id, seq)",
    "CREATE INDEX event_type_agent ON events(tenant_id, event_type, agent_id, seq)",
    "CREATE INDEX credentials_agent ON credentials(tenant_id, agent_id, expires_at)",
    "CREATE INDEX policy_change_agent ON policy_changes(tenant_id, agent_id, created_at)",
    """CREATE INDEX session_conversations ON sessions(tenant_id, agent_id, conversation_digest)
       WHERE conversation_digest IS NOT NULL""",
)


def _quote(identifier):
    return '"' + identifier.replace('"', '""') + '"'


def _snapshot(connection, table, columns):
    """Hash all original columns and implicit row order without logging content."""
    digest = hashlib.sha256()
    count = 0
    for row in connection.execute(f"SELECT rowid,{columns} FROM {table} ORDER BY rowid"):
        encoded = json.dumps(tuple(row), separators=(",", ":"), default=lambda blob: {"bytes": blob.hex()})
        digest.update(encoded.encode("ascii"))
        digest.update(b"\n")
        count += 1
    return count, digest.digest()


def _journal_identity(connection):
    report = verify_journal(connection)
    if report["status"] != "verified":
        raise sqlite3.DatabaseError("MIGRATION_JOURNAL_VERIFICATION_FAILED")
    return tuple(report[field] for field in ("checked_events", "baseline_seq", "last_seq", "head_digest"))


def apply(connection):
    journal_before = _journal_identity(connection)
    sequence = connection.execute("SELECT seq FROM sqlite_sequence WHERE name='events'").fetchone()
    originals = {}
    for name, schema in TABLES.items():
        table, staging = _quote(name), _quote("__soc_v2_" + name)
        columns = ",".join(_quote(row["name"]) for row in connection.execute(f"PRAGMA table_info({table})"))
        before = _snapshot(connection, table, columns)
        connection.execute(f"""CREATE TABLE {staging} (
            tenant_id TEXT NOT NULL DEFAULT 'default',
            {schema}
        )""")
        # Copy the rowid used to identify the most recently issued conversation lease.
        connection.execute(f"""INSERT INTO {staging}(rowid, tenant_id, {columns})
            SELECT rowid, ?, {columns} FROM {table}""", (DEFAULT_TENANT,))
        originals[name] = columns, before

    for name in TABLES:
        connection.execute(f"DROP TABLE {_quote(name)}")
    for name in TABLES:
        connection.execute(f"ALTER TABLE {_quote('__soc_v2_' + name)} RENAME TO {_quote(name)}")
    for sql in INDEXES:
        connection.execute(sql)

    if sequence is not None:
        connection.execute("""UPDATE audit_checkpoint SET sequence_floor=?
            WHERE tenant_id=? AND singleton=1 AND last_seq<?""", (sequence[0], DEFAULT_TENANT, sequence[0]))
    for name, (columns, before) in originals.items():
        if _snapshot(connection, _quote(name), columns) != before:
            raise sqlite3.DatabaseError(f"MIGRATION_ROW_VERIFICATION_FAILED:{name}")
    if _journal_identity(connection) != journal_before:
        raise sqlite3.DatabaseError("MIGRATION_JOURNAL_CHANGED")
