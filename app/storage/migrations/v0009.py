"""Protect policy versions and persist lease-independent tool claim counters."""
import sqlite3


def apply(connection):
    connection.execute("""CREATE TRIGGER policy_version_no_update BEFORE UPDATE ON policies
        BEGIN SELECT RAISE(ABORT, 'POLICY_VERSION_IMMUTABLE'); END""")
    connection.execute("""CREATE TRIGGER policy_version_no_delete BEFORE DELETE ON policies
        BEGIN SELECT RAISE(ABORT, 'POLICY_VERSION_IMMUTABLE'); END""")
    # Also cover INSERT OR REPLACE with recursive triggers disabled.
    connection.execute("""CREATE TRIGGER policy_version_no_replace BEFORE INSERT ON policies
        WHEN EXISTS (SELECT 1 FROM policies WHERE tenant_id=NEW.tenant_id
            AND agent_id=NEW.agent_id AND version=NEW.version)
        BEGIN SELECT RAISE(ABORT, 'POLICY_VERSION_IMMUTABLE'); END""")

    connection.execute("ALTER TABLE policy_changes ADD COLUMN author_subject TEXT")
    connection.execute("ALTER TABLE policy_changes ADD COLUMN reviewer_subject TEXT")
    connection.execute("""CREATE TRIGGER policy_change_candidate_immutable BEFORE UPDATE OF
        tenant_id,change_id,agent_id,base_version,base_digest,candidate_manifest,candidate_digest,
        source_version,created_by,created_at,author_subject ON policy_changes
        BEGIN SELECT RAISE(ABORT, 'POLICY_CANDIDATE_IMMUTABLE'); END""")

    missing = connection.execute("""SELECT 1 FROM decisions d WHERE NOT EXISTS (
        SELECT 1 FROM policies p WHERE p.tenant_id=d.tenant_id AND p.agent_id=d.agent_id
        AND p.version=d.policy_version) LIMIT 1""").fetchone()
    if missing is not None:
        raise sqlite3.IntegrityError("DECISION_POLICY_VERSION_MISSING")
    # Preserve existing decision rows and journal bytes. These guards enforce
    # the composite reference without rebuilding the audit-adjacent table.
    for operation, trigger in (
        ("INSERT", "decision_policy_version_insert"),
        ("UPDATE OF tenant_id,agent_id,policy_version", "decision_policy_version_update"),
    ):
        connection.execute(f"""CREATE TRIGGER {trigger} BEFORE {operation} ON decisions
            WHEN NOT EXISTS (SELECT 1 FROM policies WHERE tenant_id=NEW.tenant_id
                AND agent_id=NEW.agent_id AND version=NEW.policy_version)
            BEGIN SELECT RAISE(ABORT, 'DECISION_POLICY_VERSION_MISSING'); END""")
    connection.execute("ALTER TABLE decisions ADD COLUMN rate_scope TEXT")
    connection.execute("""UPDATE decisions AS d SET rate_scope=
        CASE WHEN s.conversation_digest IS NULL THEN 's:' || s.session_id
             ELSE 'c:' || s.conversation_digest END
        FROM sessions AS s WHERE d.tenant_id=s.tenant_id AND d.session_id=s.session_id
        AND d.agent_id=s.agent_id AND d.kind='tool' AND d.claimed_at IS NOT NULL""")
    connection.execute("""CREATE INDEX decisions_tool_rate_claims ON decisions
        (tenant_id,agent_id,rate_scope,name,claimed_at,decision_id)
        WHERE rate_scope IS NOT NULL AND claimed_at IS NOT NULL""")
    connection.execute("""CREATE INDEX events_agent_policy_replay ON events
        (tenant_id,agent_id,seq DESC) WHERE event_type='policy.decision' AND decision_id IS NOT NULL""")
    connection.execute("""CREATE INDEX events_decision_claim_sequence ON events
        (tenant_id,decision_id,seq) WHERE event_type='policy.decision' AND sequence_steps=1""")

    connection.execute("""CREATE TABLE tool_rate_counters (
        tenant_id TEXT NOT NULL DEFAULT 'default',
        agent_id TEXT NOT NULL,
        scope_key TEXT NOT NULL CHECK(length(scope_key) BETWEEN 3 AND 82),
        tool_name TEXT NOT NULL,
        policy_version INTEGER NOT NULL,
        window_seconds INTEGER NOT NULL CHECK(window_seconds BETWEEN 1 AND 86400),
        window_start INTEGER NOT NULL CHECK(window_start >= 0),
        claims INTEGER NOT NULL CHECK(claims BETWEEN 1 AND 10000),
        PRIMARY KEY(tenant_id,agent_id,scope_key,tool_name),
        FOREIGN KEY(tenant_id,agent_id,policy_version) REFERENCES policies(tenant_id,agent_id,version)
    )""")
