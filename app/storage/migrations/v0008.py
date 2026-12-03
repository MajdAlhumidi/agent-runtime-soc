"""Index bounded sequence history without changing canonical journal fields."""


def apply(connection):
    connection.execute("ALTER TABLE events ADD COLUMN sequence_scope TEXT")
    connection.execute("""ALTER TABLE events ADD COLUMN sequence_steps INTEGER NOT NULL DEFAULT 0
        CHECK(typeof(sequence_steps)='integer' AND sequence_steps BETWEEN 0 AND 63
            AND ((sequence_steps=0)=(sequence_scope IS NULL)))""")
    connection.execute("ALTER TABLE decisions ADD COLUMN sequence_binding TEXT")

    # Freeze the v1 step codes and the interpretation of historical evidence.
    # Only gateway/core events bound to a stored decision and lease qualify.
    connection.execute("""WITH history AS (
        SELECT e.tenant_id,e.seq,e.event_type,d.name,
               CASE WHEN s.conversation_digest IS NULL THEN 's:' || s.session_id
                    ELSE 'c:' || s.conversation_digest END AS scope,
               CASE WHEN json_valid(e.payload) THEN e.payload ELSE '{}' END AS data
        FROM events e
        JOIN decisions d ON d.tenant_id=e.tenant_id AND d.decision_id=e.decision_id
            AND d.agent_id=e.agent_id AND d.session_id=e.session_id
        JOIN sessions s ON s.tenant_id=e.tenant_id AND s.agent_id=e.agent_id AND s.session_id=e.session_id
        WHERE e.event_type IN ('policy.decision','tool.outcome','llm.outcome','memory.outcome')
    ), steps AS (
        SELECT tenant_id,seq,scope,CASE
            WHEN event_type='policy.decision' AND json_extract(data,'$.source')='security_core'
                AND json_extract(data,'$.actor_type')='agent' THEN CASE
                    WHEN json_extract(data,'$.details.state')='claimed' THEN 1
                    WHEN json_extract(data,'$.details.state')='denied'
                        AND json_extract(data,'$.reason_code')<>'SESSION_NOT_ACTIVE' THEN 2
                    ELSE 0 END
            WHEN event_type<>'policy.decision' AND json_extract(data,'$.source')='execution_gateway'
                AND json_extract(data,'$.actor_type')='service' THEN CASE
                    WHEN json_extract(data,'$.details.status') IN ('FAILED','UNKNOWN') THEN 4
                    WHEN json_extract(data,'$.details.status')='SUCCEEDED'
                        AND json_extract(data,'$.details.release_status')='permitted' THEN
                        (CASE WHEN name IN ('catalog_lookup','store_catalog_lookup') THEN 8
                              WHEN name='memory_read' THEN 48 ELSE 0 END)
                        | (CASE WHEN json_extract(data,'$.details.dlp_signal')='REDACTED' THEN 32 ELSE 0 END)
                    ELSE 0 END
            ELSE 0 END AS flags
        FROM history
    )
    UPDATE events AS e SET sequence_scope=steps.scope, sequence_steps=steps.flags FROM steps
    WHERE e.tenant_id=steps.tenant_id AND e.seq=steps.seq AND steps.flags>0""")

    connection.execute("""CREATE INDEX events_sequence_window
        ON events(tenant_id,agent_id,sequence_scope,occurred_at DESC,seq DESC,sequence_steps)
        WHERE sequence_steps>0""")
