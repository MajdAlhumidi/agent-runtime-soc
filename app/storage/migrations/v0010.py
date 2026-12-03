"""Tenant-scoped MCP identity, immutable pins and review evidence."""


def apply(connection):
    connection.execute("""CREATE TABLE mcp_servers (
        tenant_id TEXT NOT NULL DEFAULT 'default',
        server_id TEXT NOT NULL,
        server_name TEXT NOT NULL,
        server_version TEXT NOT NULL,
        endpoint_digest TEXT NOT NULL CHECK(length(endpoint_digest)=64),
        PRIMARY KEY(tenant_id,server_id)
    )""")
    connection.execute("""CREATE TABLE mcp_tool_versions (
        tenant_id TEXT NOT NULL DEFAULT 'default',
        alias TEXT NOT NULL,
        version INTEGER NOT NULL CHECK(version>0),
        server_id TEXT NOT NULL,
        descriptor TEXT NOT NULL,
        descriptor_digest TEXT NOT NULL CHECK(length(descriptor_digest)=64),
        created_at REAL NOT NULL,
        PRIMARY KEY(tenant_id,alias,version),
        UNIQUE(tenant_id,alias,version,descriptor_digest),
        FOREIGN KEY(tenant_id,server_id) REFERENCES mcp_servers(tenant_id,server_id)
    )""")
    connection.execute("""CREATE TABLE mcp_tools (
        tenant_id TEXT NOT NULL DEFAULT 'default',
        alias TEXT NOT NULL,
        active_version INTEGER NOT NULL,
        generation INTEGER NOT NULL CHECK(generation>=0),
        status TEXT NOT NULL CHECK(status IN ('active','quarantined')),
        quarantine_event_id TEXT,
        PRIMARY KEY(tenant_id,alias),
        FOREIGN KEY(tenant_id,alias,active_version) REFERENCES mcp_tool_versions(tenant_id,alias,version),
        FOREIGN KEY(tenant_id,quarantine_event_id) REFERENCES events(tenant_id,event_id),
        CHECK((status='quarantined')=(quarantine_event_id IS NOT NULL))
    )""")
    connection.execute("""CREATE TABLE mcp_pin_changes (
        tenant_id TEXT NOT NULL DEFAULT 'default',
        change_id TEXT NOT NULL,
        alias TEXT NOT NULL,
        base_version INTEGER,
        base_generation INTEGER NOT NULL,
        server_id TEXT NOT NULL,
        server_name TEXT NOT NULL,
        server_version TEXT NOT NULL,
        endpoint_digest TEXT NOT NULL,
        descriptor TEXT NOT NULL,
        descriptor_digest TEXT NOT NULL,
        candidate_digest TEXT NOT NULL,
        justification TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('draft','reviewed','rejected','published')),
        created_by TEXT NOT NULL,
        author_subject TEXT,
        created_at REAL NOT NULL,
        reviewed_by TEXT,
        reviewer_subject TEXT,
        reviewed_at REAL,
        published_by TEXT,
        published_version INTEGER,
        PRIMARY KEY(tenant_id,change_id),
        FOREIGN KEY(tenant_id,alias,base_version) REFERENCES mcp_tool_versions(tenant_id,alias,version),
        FOREIGN KEY(tenant_id,alias,published_version) REFERENCES mcp_tool_versions(tenant_id,alias,version)
    )""")
    connection.execute("""CREATE TABLE mcp_decision_pins (
        tenant_id TEXT NOT NULL DEFAULT 'default',
        decision_id TEXT NOT NULL,
        alias TEXT NOT NULL,
        version INTEGER NOT NULL,
        descriptor_digest TEXT NOT NULL,
        PRIMARY KEY(tenant_id,decision_id),
        FOREIGN KEY(tenant_id,decision_id) REFERENCES decisions(tenant_id,decision_id),
        FOREIGN KEY(tenant_id,alias,version,descriptor_digest)
            REFERENCES mcp_tool_versions(tenant_id,alias,version,descriptor_digest)
    )""")
    connection.execute("""CREATE INDEX mcp_decision_pins_by_tool ON mcp_decision_pins
        (tenant_id,alias,version,decision_id)""")
    for table, identity in (
        ("mcp_servers", "server_id=NEW.server_id"),
        ("mcp_tool_versions", "alias=NEW.alias AND version=NEW.version"),
        ("mcp_decision_pins", "decision_id=NEW.decision_id"),
    ):
        for operation in ("UPDATE", "DELETE"):
            connection.execute(f"""CREATE TRIGGER {table}_no_{operation.lower()} BEFORE {operation} ON {table}
                BEGIN SELECT RAISE(ABORT, 'MCP_RECORD_IMMUTABLE'); END""")
        connection.execute(f"""CREATE TRIGGER {table}_no_replace BEFORE INSERT ON {table}
            WHEN EXISTS (SELECT 1 FROM {table} WHERE tenant_id=NEW.tenant_id AND {identity})
            BEGIN SELECT RAISE(ABORT, 'MCP_RECORD_IMMUTABLE'); END""")
    connection.execute("""CREATE TRIGGER mcp_pin_candidate_immutable BEFORE UPDATE OF
        tenant_id,change_id,alias,base_version,base_generation,server_id,server_name,server_version,
        endpoint_digest,descriptor,descriptor_digest,candidate_digest,justification,created_by,author_subject,created_at
        ON mcp_pin_changes BEGIN SELECT RAISE(ABORT, 'MCP_CANDIDATE_IMMUTABLE'); END""")
