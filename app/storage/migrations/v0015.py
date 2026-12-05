"""Link registered agents, inventory posture, and immutable policy versions."""
from ..sensitive_columns import SENSITIVE_COLUMNS_V0015
from ..sqlite import register_ciphertext_guards, register_live_views


def apply(connection):
    connection.execute("""CREATE TABLE agent_inventory (
        tenant_id TEXT NOT NULL DEFAULT 'default',
        agent_id TEXT NOT NULL,
        policy_version INTEGER,
        reviewed_policy_version INTEGER CHECK(reviewed_policy_version=policy_version),
        metadata TEXT,
        lifecycle TEXT NOT NULL CHECK(lifecycle IN ('active','suspended','retired')),
        revision INTEGER NOT NULL DEFAULT 1 CHECK(revision>0),
        largest_budget INTEGER NOT NULL DEFAULT 0 CHECK(largest_budget BETWEEN 0 AND 1000000000),
        observed_obo INTEGER NOT NULL DEFAULT 0 CHECK(observed_obo IN (0,1)),
        observed_sensitive INTEGER NOT NULL DEFAULT 0 CHECK(observed_sensitive IN (0,1)),
        CHECK(policy_version IS NOT NULL OR lifecycle='suspended'),
        PRIMARY KEY(tenant_id,agent_id),
        FOREIGN KEY(tenant_id,agent_id) REFERENCES agents(tenant_id,agent_id),
        FOREIGN KEY(tenant_id,agent_id,policy_version) REFERENCES policies(tenant_id,agent_id,version)
    )""")
    connection.execute("""WITH observed AS (
        SELECT s.tenant_id,s.agent_id,MAX(s.budget_limit) AS budget,MAX(d.session_id IS NOT NULL) AS obo
        FROM sessions s LEFT JOIN session_delegations d USING(tenant_id,session_id)
        GROUP BY s.tenant_id,s.agent_id
    ) INSERT INTO agent_inventory(tenant_id,agent_id,policy_version,lifecycle,largest_budget,observed_obo)
        SELECT a.tenant_id,a.agent_id,p.version,
               CASE WHEN a.status='active' AND p.version IS NOT NULL THEN 'active' ELSE 'suspended' END,
               COALESCE(o.budget,0),COALESCE(o.obo,0)
        FROM agents a LEFT JOIN observed o USING(tenant_id,agent_id)
        LEFT JOIN policies p ON p.tenant_id=a.tenant_id AND p.agent_id=a.agent_id AND p.version=a.policy_version""")
    connection.execute("""CREATE INDEX inventory_recent_containment ON circuit_breaker_states
        (tenant_id,agent_id,triggered_at DESC)""")
    connection.execute("""CREATE INDEX inventory_frozen_leases ON sessions
        (tenant_id,agent_id) WHERE status='frozen'""")
    connection.execute("""CREATE INDEX inventory_recent_signals ON events
        (tenant_id,seq DESC) WHERE event_type='inventory.shadow_signal'""")
    registry = {"agent_inventory": SENSITIVE_COLUMNS_V0015["agent_inventory"]}
    register_live_views(connection, registry)
    register_ciphertext_guards(connection, registry)
