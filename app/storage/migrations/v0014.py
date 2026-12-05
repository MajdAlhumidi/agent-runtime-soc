"""Persist circuit scopes, idempotent counter deltas and minute baselines."""
from ..sensitive_columns import SENSITIVE_COLUMNS_V0014
from ..sqlite import register_ciphertext_guards


def apply(connection):
    connection.execute("""CREATE TABLE circuit_breaker_counters (
        tenant_id TEXT NOT NULL DEFAULT 'default',
        agent_id TEXT NOT NULL,
        decision_id TEXT NOT NULL,
        scope_key TEXT NOT NULL,
        signature TEXT NOT NULL,
        kind TEXT NOT NULL CHECK(kind IN ('tool','llm','memory')),
        name TEXT NOT NULL,
        recorded_at REAL NOT NULL,
        units INTEGER NOT NULL CHECK(units>=0),
        denied INTEGER NOT NULL CHECK(denied IN (0,1)),
        failed INTEGER NOT NULL DEFAULT 0 CHECK(failed IN (0,1)),
        PRIMARY KEY(tenant_id,decision_id),
        FOREIGN KEY(tenant_id,agent_id) REFERENCES agents(tenant_id,agent_id),
        FOREIGN KEY(tenant_id,decision_id) REFERENCES decisions(tenant_id,decision_id)
    )""")
    connection.execute("""CREATE INDEX breaker_agent_window ON circuit_breaker_counters
        (tenant_id,agent_id,recorded_at DESC,decision_id DESC)""")
    connection.execute("""CREATE INDEX breaker_session_window ON circuit_breaker_counters
        (tenant_id,agent_id,substr(scope_key,22,32),recorded_at DESC,decision_id DESC)""")
    connection.execute("""CREATE INDEX breaker_tool_window ON circuit_breaker_counters
        (tenant_id,agent_id,substr(scope_key,22,32),kind,name,recorded_at DESC,decision_id DESC)""")
    connection.execute("""CREATE TABLE circuit_breaker_baselines (
        tenant_id TEXT NOT NULL DEFAULT 'default',
        agent_id TEXT NOT NULL,
        bucket INTEGER NOT NULL,
        samples INTEGER NOT NULL CHECK(samples>0),
        denials INTEGER NOT NULL CHECK(denials BETWEEN 0 AND samples),
        failures INTEGER NOT NULL DEFAULT 0 CHECK(failures BETWEEN 0 AND samples),
        PRIMARY KEY(tenant_id,agent_id,bucket),
        FOREIGN KEY(tenant_id,agent_id) REFERENCES agents(tenant_id,agent_id)
    )""")
    connection.execute("""CREATE TABLE circuit_breaker_states (
        tenant_id TEXT NOT NULL DEFAULT 'default',
        breaker_id TEXT NOT NULL,
        agent_id TEXT NOT NULL,
        session_id TEXT NOT NULL,
        scope TEXT NOT NULL CHECK(scope IN ('tool','session','agent')),
        scope_key TEXT,
        tool_name TEXT,
        action TEXT NOT NULL CHECK(action IN ('throttle','freeze')),
        cooldown_until REAL,
        policy_version INTEGER NOT NULL,
        rule_id TEXT NOT NULL,
        decision_id TEXT NOT NULL,
        trigger_event_id TEXT NOT NULL,
        triggered_at REAL NOT NULL,
        released_at REAL,
        PRIMARY KEY(tenant_id,breaker_id),
        UNIQUE(tenant_id,trigger_event_id),
        CHECK((scope='agent')=(scope_key IS NULL)),
        CHECK((scope='tool')=(tool_name IS NOT NULL)),
        CHECK((action='freeze')=(cooldown_until IS NULL)),
        FOREIGN KEY(tenant_id,agent_id,policy_version) REFERENCES policies(tenant_id,agent_id,version),
        FOREIGN KEY(tenant_id,session_id) REFERENCES sessions(tenant_id,session_id),
        FOREIGN KEY(tenant_id,decision_id) REFERENCES decisions(tenant_id,decision_id),
        FOREIGN KEY(tenant_id,trigger_event_id) REFERENCES events(tenant_id,event_id)
    )""")
    connection.execute("""CREATE INDEX breaker_active_states ON circuit_breaker_states
        (tenant_id,agent_id,cooldown_until) WHERE released_at IS NULL""")
    connection.execute("""CREATE INDEX breaker_history ON circuit_breaker_states
        (tenant_id,agent_id,scope,rule_id,triggered_at DESC)""")
    connection.execute("""CREATE INDEX breaker_console ON circuit_breaker_states
        (tenant_id,triggered_at DESC,breaker_id) WHERE released_at IS NULL""")
    register_ciphertext_guards(connection, {
        table: SENSITIVE_COLUMNS_V0014[table] for table in ("circuit_breaker_counters", "circuit_breaker_states")
    })
