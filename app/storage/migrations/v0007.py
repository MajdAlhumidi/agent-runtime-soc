"""Seed lease and conversation taint without changing historical audit bytes."""


def apply(connection):
    connection.execute("""CREATE TABLE taint_scopes (
        tenant_id TEXT NOT NULL DEFAULT 'default',
        agent_id TEXT NOT NULL,
        scope_kind TEXT NOT NULL CHECK(scope_kind IN ('session', 'conversation')),
        scope_key TEXT NOT NULL,
        flags INTEGER NOT NULL CHECK(typeof(flags) = 'integer' AND flags BETWEEN 0 AND 3),
        PRIMARY KEY(tenant_id, agent_id, scope_kind, scope_key),
        FOREIGN KEY(tenant_id, agent_id) REFERENCES agents(tenant_id, agent_id)
    )""")
    connection.execute("""CREATE TABLE provenance_records (
        tenant_id TEXT NOT NULL DEFAULT 'default',
        session_id TEXT NOT NULL,
        provenance_id TEXT NOT NULL,
        event_id TEXT NOT NULL,
        source TEXT NOT NULL CHECK(source IN (
            'llm_input', 'memory_input', 'tool_input', 'sdk_input', 'fixture_model',
            'external_model', 'local_tool', 'external_tool', 'memory_write', 'memory_read'
        )),
        observed_mask INTEGER NOT NULL CHECK(typeof(observed_mask) = 'integer' AND observed_mask BETWEEN 0 AND 3),
        active_mask INTEGER NOT NULL CHECK(typeof(active_mask) = 'integer' AND active_mask BETWEEN 0 AND 3),
        entered_session INTEGER NOT NULL CHECK(entered_session IN (0, 1)),
        parent_provenance_id TEXT,
        PRIMARY KEY(tenant_id, session_id, provenance_id),
        UNIQUE(tenant_id, event_id),
        FOREIGN KEY(tenant_id, session_id) REFERENCES sessions(tenant_id, session_id),
        FOREIGN KEY(tenant_id, event_id) REFERENCES events(tenant_id, event_id),
        FOREIGN KEY(tenant_id, session_id, parent_provenance_id)
            REFERENCES provenance_records(tenant_id, session_id, provenance_id)
    )""")
    connection.execute("""ALTER TABLE decisions ADD COLUMN taint_mask INTEGER NOT NULL DEFAULT 0
        CHECK(typeof(taint_mask) = 'integer' AND taint_mask BETWEEN 0 AND 3)""")
    connection.execute("""ALTER TABLE decisions ADD COLUMN taint_relevance INTEGER NOT NULL DEFAULT 3
        CHECK(typeof(taint_relevance) = 'integer' AND taint_relevance IN (2, 3))""")
    # Use only server-produced evidence. An old SDK claim alone establishes no context.
    connection.execute("""WITH history AS (
        SELECT e.tenant_id,e.session_id,e.event_type,d.name,
               CASE WHEN json_valid(e.payload) THEN e.payload ELSE '{}' END AS data
        FROM events e LEFT JOIN decisions d ON d.tenant_id=e.tenant_id AND d.decision_id=e.decision_id
        WHERE e.session_id IS NOT NULL AND e.event_type IN (
            'llm.outcome', 'memory.outcome', 'tool.outcome', 'data.guard_blocked', 'data.guard_redacted', 'data.guard_review'
        )
    ), lease_flags AS (
        SELECT tenant_id, session_id,
            MAX(CASE WHEN event_type='llm.outcome' OR
                (event_type='memory.outcome' AND json_extract(data,'$.details.status')='SUCCEEDED') OR
                (event_type='tool.outcome' AND name='store_catalog_lookup'
                 AND json_extract(data,'$.details.release_status')='permitted') OR
                json_extract(data,'$.details.direction')='input' THEN 1 ELSE 0 END) AS outside,
            MAX(CASE WHEN (event_type='memory.outcome' AND json_extract(data,'$.details.provenance.access')='read'
                          AND json_extract(data,'$.details.status')='SUCCEEDED') OR
                json_extract(data,'$.details.direction')='input' OR
                (json_extract(data,'$.details.dlp_signal')='REDACTED'
                 AND json_extract(data,'$.details.release_status')='permitted') THEN 2 ELSE 0 END) AS private
        FROM history WHERE json_extract(data,'$.actor_type')='service'
          AND json_extract(data,'$.source')=CASE WHEN event_type LIKE 'data.%' THEN 'content_guard' ELSE 'execution_gateway' END
        GROUP BY tenant_id, session_id
    )
    INSERT INTO taint_scopes(tenant_id,agent_id,scope_kind,scope_key,flags)
    SELECT s.tenant_id,s.agent_id,CASE WHEN s.conversation_digest IS NULL THEN 'session' ELSE 'conversation' END,
           COALESCE(s.conversation_digest,s.session_id),MAX(COALESCE(f.outside,0)) | MAX(COALESCE(f.private,0))
    FROM sessions s LEFT JOIN lease_flags f USING(tenant_id,session_id)
    GROUP BY s.tenant_id,s.agent_id,3,4""")
