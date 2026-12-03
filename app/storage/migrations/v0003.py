"""Add tenant-scoped candidate selection and journal lookup indexes."""


def apply(connection):
    connection.execute("""CREATE UNIQUE INDEX policy_change_agent_identity
        ON policy_changes(tenant_id, agent_id, change_id)""")
    connection.execute("""CREATE TABLE policy_shadow_candidates (
        tenant_id TEXT NOT NULL DEFAULT 'default',
        agent_id TEXT NOT NULL,
        change_id TEXT NOT NULL,
        candidate_digest TEXT NOT NULL,
        selected_at REAL NOT NULL,
        stopped_at REAL,
        PRIMARY KEY(tenant_id, change_id),
        FOREIGN KEY(tenant_id, agent_id, change_id)
            REFERENCES policy_changes(tenant_id, agent_id, change_id)
    )""")
    connection.execute("""CREATE INDEX policy_shadow_agent_digest
        ON policy_shadow_candidates(tenant_id, agent_id, candidate_digest)""")
    connection.execute("""CREATE UNIQUE INDEX policy_shadow_active
        ON policy_shadow_candidates(tenant_id, agent_id) WHERE stopped_at IS NULL""")
    connection.execute("""CREATE INDEX shadow_events_by_seq
        ON events(tenant_id, seq) WHERE event_type='policy.shadow_evaluated'""")
