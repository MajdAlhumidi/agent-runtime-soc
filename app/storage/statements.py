"""SQLite statements for the transaction-scoped repository.

The repository binds ?1 from the server's tenant context. Caller arguments
start at ?2. Joins and subqueries correlate on the same tenant key.
"""
from enum import Enum


class Statement(Enum):
    # Credential references
    CREDENTIAL_REFERENCE = """SELECT scope, provider, locator, audience_digest
        FROM soc_read_credential_references WHERE tenant_id=?1 AND scope=?2"""
    UPSERT_CREDENTIAL_REFERENCE = """INSERT INTO credential_references
        (tenant_id, scope, provider, locator, audience_digest) VALUES (?1, ?2, ?3,soc_seal(?1,'credential_references','locator',?4), ?5)
        ON CONFLICT(tenant_id, scope) DO UPDATE SET
            provider=excluded.provider, locator=excluded.locator, audience_digest=excluded.audience_digest"""
    DELETE_CREDENTIAL_REFERENCE = "DELETE FROM credential_references WHERE tenant_id=?1 AND scope=?2"

    # Journal
    AUDIT_CHECKPOINT = "SELECT * FROM audit_checkpoint WHERE tenant_id=?1 AND singleton=1"
    EVENT_TAIL = "SELECT * FROM soc_read_events WHERE tenant_id=?1 ORDER BY seq DESC LIMIT 1"
    INTEGRITY_TAIL = "SELECT * FROM audit_integrity WHERE tenant_id=?1 ORDER BY seq DESC LIMIT 1"
    JOURNAL_SCAN = """SELECT * FROM soc_read_events e
        LEFT JOIN audit_integrity j USING(tenant_id,seq)
        WHERE e.tenant_id=?1 ORDER BY e.seq"""
    EARLIEST_ORPHAN_INTEGRITY = """SELECT j.seq FROM audit_integrity j
        LEFT JOIN soc_read_events e USING(tenant_id,seq)
        WHERE j.tenant_id=?1 AND e.seq IS NULL ORDER BY j.seq LIMIT 1"""
    INTEGRITY_EXISTS = "SELECT 1 FROM audit_integrity WHERE tenant_id=?1 LIMIT 1"
    JOURNAL_EVENTS = "SELECT * FROM soc_read_events WHERE tenant_id=?1 ORDER BY seq"
    INSERT_INTEGRITY = "INSERT INTO audit_integrity(tenant_id,seq,previous_digest,digest) VALUES(?1,?2,?3,?4)"
    INSERT_CANONICAL_INTEGRITY = """INSERT INTO audit_integrity
        (tenant_id,seq,previous_digest,digest,canonical_version,chain_id) VALUES(?1,?2,?3,?4,?5,?6)"""
    INSERT_CHECKPOINT = """INSERT INTO audit_checkpoint(tenant_id,singleton,baseline_seq,last_seq,head_digest,initialized_at)
        VALUES(?1,1,?2,?3,?4,?5)"""
    JOURNAL_EVENT_BY_ID = "SELECT * FROM soc_read_events WHERE tenant_id=?1 AND event_id=?2"
    ADVANCE_CHECKPOINT = "UPDATE audit_checkpoint SET last_seq=?2,head_digest=?3 WHERE tenant_id=?1 AND singleton=1"
    DECISION_EVENTS = "SELECT seq,payload FROM soc_read_events WHERE tenant_id=?1 AND decision_id=?2 ORDER BY seq"
    DECISION_EVENT_EXISTS = "SELECT 1 FROM soc_read_events WHERE tenant_id=?1 AND decision_id=?2 AND event_type='policy.decision'"
    NEW_EVENT_EXISTS = "SELECT 1 FROM soc_read_events WHERE tenant_id=?1 AND seq>?2 LIMIT 1"
    EVENTS_ASC = "SELECT seq,payload FROM soc_read_events WHERE tenant_id=?1 AND seq>?2 ORDER BY seq LIMIT ?3"
    EVENT_BY_DEDUP_KEY = "SELECT event_id FROM events WHERE tenant_id=?1 AND substr(dedup_key,22,32)=soc_token(?1,'events','dedup_key',?2)"
    INSERT_EVENT = """INSERT INTO events(tenant_id,seq,event_id,dedup_key,occurred_at,event_type,agent_id,session_id,decision_id,payload)
        SELECT ?1,MAX(last_seq,sequence_floor)+1,?2,soc_seal(?1,'events','dedup_key',?3),?4,?5,?6,?7,?8,soc_seal(?1,'events','payload',?9) FROM audit_checkpoint
        WHERE tenant_id=?1 AND singleton=1"""
    INSERT_SEQUENCE_EVENT = """INSERT INTO events(tenant_id,seq,event_id,dedup_key,occurred_at,event_type,
        agent_id,session_id,decision_id,payload,sequence_scope,sequence_steps)
        SELECT ?1,MAX(last_seq,sequence_floor)+1,?2,soc_seal(?1,'events','dedup_key',?3),?4,?5,?6,?7,?8,soc_seal(?1,'events','payload',?9),soc_seal(?1,'events','sequence_scope',?10),?11 FROM audit_checkpoint
        WHERE tenant_id=?1 AND singleton=1"""
    SEQUENCE_HISTORY = """SELECT seq,occurred_at,sequence_steps FROM events
        WHERE tenant_id=?1 AND agent_id=?2 AND substr(sequence_scope,22,32)=soc_token(?1,'events','sequence_scope',?3) AND sequence_steps>0
        AND occurred_at BETWEEN ?4 AND ?5 ORDER BY occurred_at DESC,seq DESC LIMIT ?6"""
    EVENT_BY_ID = "SELECT seq,payload FROM soc_read_events WHERE tenant_id=?1 AND event_id=?2"
    EVENTS_DESC = "SELECT seq,payload FROM soc_read_events WHERE tenant_id=?1 AND seq>?2 ORDER BY seq DESC LIMIT ?3"

    # Identity and authorization
    DECISION_BY_ID = "SELECT * FROM soc_read_decisions WHERE tenant_id=?1 AND decision_id=?2"
    AGENT_CREDENTIAL_WITH_STATUS = """SELECT k.*,a.status FROM soc_read_credentials k JOIN soc_read_agents a USING(tenant_id,agent_id)
        WHERE k.tenant_id=?1 AND k.key_id=?2"""
    AGENT_CREDENTIAL_ACTIVE = """SELECT 1 FROM soc_read_credentials k JOIN soc_read_agents a USING(tenant_id,agent_id)
        WHERE k.tenant_id=?1 AND k.key_id=?2 AND k.agent_id=?3
        AND k.revoked_at IS NULL AND k.expires_at>?4 AND a.status='active'"""
    SESSION_POLICY_CONTEXT = """SELECT s.*,a.policy_version,a.integrations,p.manifest,p.digest,t.flags AS taint_mask,
        d.version AS dlp_version,d.actions AS dlp_actions,d.digest AS dlp_digest
        FROM soc_read_sessions s JOIN soc_read_agents a USING(tenant_id,agent_id)
        JOIN soc_read_policies p ON p.tenant_id=a.tenant_id AND p.agent_id=a.agent_id AND p.version=a.policy_version
        LEFT JOIN taint_scopes t ON t.tenant_id=s.tenant_id AND t.agent_id=s.agent_id
          AND t.scope_kind=CASE WHEN s.conversation_digest IS NULL THEN 'session' ELSE 'conversation' END
          AND substr(t.scope_key,22,32)=soc_token(?1,'taint_scopes','scope_key',COALESCE(s.conversation_digest,s.session_id))
        LEFT JOIN dlp_policies d ON d.tenant_id=s.tenant_id AND d.version=(
            SELECT MAX(v.version) FROM dlp_policies v WHERE v.tenant_id=?1
        )
        WHERE s.tenant_id=?1 AND s.session_id=?2 AND s.agent_id=?3"""
    INSERT_AGENT_CREDENTIAL = "INSERT INTO credentials(tenant_id,key_id,agent_id,secret_digest,created_at,expires_at) VALUES(?1,?2,?3,soc_seal(?1,'credentials','secret_digest',?4),?5,?6)"
    INSERT_AGENT = """INSERT INTO agents(tenant_id,agent_id,name,framework,integrations,status,policy_version,created_at)
        VALUES(?1,?2,soc_seal(?1,'agents','name',?3),?4,soc_seal(?1,'agents','integrations',?5),?6,?7,?8)"""
    ACTIVE_AGENT_EXISTS = "SELECT 1 FROM soc_read_agents WHERE tenant_id=?1 AND agent_id=?2 AND status='active'"
    AGENT_CREDENTIAL_REVOCATION = "SELECT agent_id,revoked_at FROM soc_read_credentials WHERE tenant_id=?1 AND key_id=?2"
    REVOKE_AGENT_CREDENTIAL = "UPDATE credentials SET revoked_at=?2 WHERE tenant_id=?1 AND key_id=?3"
    AGENT_EXISTS = "SELECT 1 FROM soc_read_agents WHERE tenant_id=?1 AND agent_id=?2"
    AGENT_CREDENTIALS = """SELECT key_id,agent_id,created_at,expires_at,revoked_at
        FROM soc_read_credentials
        WHERE tenant_id=?1
            AND agent_id=?2
        ORDER BY created_at DESC"""
    AGENT_POLICY_VERSION = "SELECT policy_version FROM soc_read_agents WHERE tenant_id=?1 AND agent_id=?2"
    INVENTORY_IDENTITY = """SELECT a.agent_id,a.status,a.policy_version AS effective_version,i.policy_version,i.lifecycle,
        p.version IS NOT NULL AS policy_exists FROM agents a LEFT JOIN agent_inventory i USING(tenant_id,agent_id)
        LEFT JOIN policies p ON p.tenant_id=a.tenant_id AND p.agent_id=a.agent_id AND p.version=a.policy_version
        WHERE a.tenant_id=?1 AND a.agent_id=?2"""
    INVENTORY_SNAPSHOT = """SELECT a.agent_id,a.status,a.policy_version AS effective_version,i.policy_version,i.lifecycle,
        i.revision,i.metadata,i.reviewed_policy_version,i.largest_budget,i.observed_obo,i.observed_sensitive,
        p.version IS NOT NULL AS policy_exists,
        EXISTS(SELECT 1 FROM circuit_breaker_states b WHERE b.tenant_id=a.tenant_id AND b.agent_id=a.agent_id
          AND b.triggered_at>=?3) AS recent_containment
        FROM agents a LEFT JOIN soc_read_agent_inventory i USING(tenant_id,agent_id)
        LEFT JOIN policies p ON p.tenant_id=a.tenant_id AND p.agent_id=a.agent_id AND p.version=a.policy_version
        WHERE a.tenant_id=?1 AND a.agent_id=?2"""
    INVENTORY_LIST = """SELECT a.agent_id,a.name,a.framework,a.integrations,a.status,a.policy_version AS effective_version,
        i.policy_version,i.lifecycle,i.revision,i.metadata,i.reviewed_policy_version,i.largest_budget,
        i.observed_obo,i.observed_sensitive,p.manifest,p.digest,p.version IS NOT NULL AS policy_exists,
        EXISTS(SELECT 1 FROM circuit_breaker_states b WHERE b.tenant_id=a.tenant_id AND b.agent_id=a.agent_id
          AND b.triggered_at>=?3) AS recent_containment,
        EXISTS(SELECT 1 FROM circuit_breaker_states b WHERE b.tenant_id=a.tenant_id AND b.agent_id=a.agent_id
          AND b.released_at IS NULL AND (b.cooldown_until IS NULL OR b.cooldown_until>?4)) AS breaker_active,
        EXISTS(SELECT 1 FROM sessions s WHERE s.tenant_id=a.tenant_id AND s.agent_id=a.agent_id
          AND s.status='frozen' AND (s.expires_at>?4 OR s.conversation_digest IS NOT NULL)) AS frozen_session
        FROM soc_read_agents a LEFT JOIN soc_read_agent_inventory i USING(tenant_id,agent_id)
        LEFT JOIN soc_read_policies p ON p.tenant_id=a.tenant_id AND p.agent_id=a.agent_id AND p.version=a.policy_version
        WHERE a.tenant_id=?1 AND a.agent_id>?2 ORDER BY a.agent_id LIMIT ?5"""
    INVENTORY_INSERT = """INSERT INTO agent_inventory(tenant_id,agent_id,policy_version,metadata,lifecycle)
        VALUES(?1,?2,?3,soc_seal(?1,'agent_inventory','metadata',?4),?5)"""
    INVENTORY_LINK_POLICY = """UPDATE agent_inventory SET policy_version=?3,reviewed_policy_version=?4,revision=revision+1
        WHERE tenant_id=?1 AND agent_id=?2 AND policy_version=?5"""
    INVENTORY_UPDATE = """UPDATE agent_inventory SET metadata=soc_seal(?1,'agent_inventory','metadata',?3),
        lifecycle=?4,revision=revision+1 WHERE tenant_id=?1 AND agent_id=?2 AND revision=?5"""
    INVENTORY_CLOSE_LEASES = "UPDATE sessions SET status='closed' WHERE tenant_id=?1 AND agent_id=?2 AND status='active'"
    INVENTORY_OBSERVE_LEASE = """UPDATE agent_inventory SET largest_budget=MAX(largest_budget,?3),
        observed_obo=MAX(observed_obo,?4) WHERE tenant_id=?1 AND agent_id=?2 AND (largest_budget<?3 OR observed_obo<?4)"""
    INVENTORY_OBSERVE_SENSITIVE = "UPDATE agent_inventory SET observed_sensitive=1 WHERE tenant_id=?1 AND agent_id=?2 AND observed_sensitive=0"
    INVENTORY_SIGNALS = """SELECT seq,payload FROM soc_read_events WHERE tenant_id=?1 AND event_type='inventory.shadow_signal'
        ORDER BY seq DESC LIMIT ?2"""
    AGENT_STATUS = "SELECT status FROM soc_read_agents WHERE tenant_id=?1 AND agent_id=?2"
    LATEST_CONVERSATION_SESSION = """SELECT * FROM soc_read_sessions WHERE tenant_id=?1 AND session_id=(
        SELECT session_id FROM sessions WHERE tenant_id=?1 AND agent_id=?2 AND substr(conversation_digest,22,32)=soc_token(?1,'sessions','conversation_digest',?3) ORDER BY rowid DESC LIMIT 1)"""
    CLOSE_SESSION = "UPDATE sessions SET status='closed' WHERE tenant_id=?1 AND session_id=?2"
    INSERT_SESSION = """INSERT INTO sessions(tenant_id,session_id,agent_id,task_id,approved_task,status,budget_limit,created_at,expires_at,conversation_digest)
        VALUES(?1,?2,?3,?4,soc_seal(?1,'sessions','approved_task',?5),?6,?7,?8,?9,soc_seal(?1,'sessions','conversation_digest',?10))"""
    SESSION_BY_ID = "SELECT * FROM soc_read_sessions WHERE tenant_id=?1 AND session_id=?2"
    SESSION_DELEGATION = """SELECT d.grant,d.parent_session_id,d.root_session_id,r.revoked_at AS root_revoked_at
        FROM soc_read_session_delegations d JOIN session_delegations r
        ON r.tenant_id=d.tenant_id AND r.session_id=d.root_session_id
        WHERE d.tenant_id=?1 AND d.session_id=?2"""
    INSERT_SESSION_DELEGATION = """INSERT INTO session_delegations(tenant_id,session_id,root_session_id,parent_session_id,grant)
        VALUES(?1,?2,?3,?4,soc_seal(?1,'session_delegations','grant',?5))"""
    MARK_SESSION_DELEGATED = "UPDATE sessions SET has_delegation=1 WHERE tenant_id=?1 AND session_id=?2"
    REVOKE_SESSION_DELEGATION = """UPDATE session_delegations SET revoked_at=?2
        WHERE tenant_id=?1 AND session_id=?3 AND root_session_id=session_id AND revoked_at IS NULL"""
    BIND_DELEGATED_DECISION = """UPDATE decisions SET delegation_binding=soc_seal(?1,'decisions','delegation_binding',?3)
        WHERE tenant_id=?1 AND decision_id=?2 AND delegation_binding IS NULL"""
    DELEGATION_ISSUER_ACTIVE = """SELECT 1 FROM operator_credentials o WHERE o.tenant_id=?1 AND o.operator_id=?2
        AND o.revoked_at IS NULL AND o.expires_at>?4 AND (o.role='owner' OR (o.role='session_issuer' AND EXISTS(
            SELECT 1 FROM session_issuer_agents a WHERE a.tenant_id=o.tenant_id AND a.operator_id=o.operator_id
            AND a.agent_id=?3)))"""
    SET_SESSION_STATUS = "UPDATE sessions SET status=?2 WHERE tenant_id=?1 AND session_id=?3"
    SESSION_BUDGET = "SELECT budget_limit,budget_used FROM soc_read_sessions WHERE tenant_id=?1 AND session_id=?2"
    INSERT_DECISION = """INSERT INTO decisions(tenant_id,decision_id,agent_id,session_id,task_id,request_id,fingerprint,policy_version, kind,name,target,review_json,decision,reason_code,state,created_at,updated_at,dlp_version,taint_mask,taint_relevance,sequence_binding)
        VALUES(?1,?2,?3,?4,?5,soc_seal(?1,'decisions','request_id',?6),soc_seal(?1,'decisions','fingerprint',?7),?8,?9,?10,soc_seal(?1,'decisions','target',?11),soc_seal(?1,'decisions','review_json',?12),?13,?14,?15,?16,?17,?18,?19,?20,soc_seal(?1,'decisions','sequence_binding',?21))"""
    REFUND_SESSION_BUDGET = "UPDATE sessions SET budget_used=budget_used-?2 WHERE tenant_id=?1 AND session_id=?3"
    DENY_UNCLAIMED_DECISION = """UPDATE decisions SET decision='DENY',reason_code=?2,state='denied',cost_units=0,updated_at=?3
        WHERE tenant_id=?1
            AND decision_id=?4"""
    SESSION_REQUEST_DECISION = """SELECT d.* FROM decisions i JOIN soc_read_decisions d USING(tenant_id,decision_id)
        WHERE i.tenant_id=?1 AND i.agent_id=?2 AND i.session_id=?3 AND substr(i.request_id,22,32)=soc_token(?1,'decisions','request_id',?4)"""
    CONVERSATION_REQUEST_EXISTS = """SELECT 1 FROM sessions s JOIN decisions d USING(tenant_id,session_id)
        WHERE s.tenant_id=?1 AND s.agent_id=?2 AND substr(s.conversation_digest,22,32)=soc_token(?1,'sessions','conversation_digest',?3)
        AND d.agent_id=s.agent_id AND substr(d.request_id,22,32)=soc_token(?1,'decisions','request_id',?4) LIMIT 1"""
    AVAILABLE_BOUND_APPROVAL = """SELECT *
        FROM soc_read_approvals
        WHERE tenant_id=?1
            AND decision_id=?2
            AND fingerprint=?3
            AND policy_version=?4
            AND consumed_at IS NULL
            AND expires_at>?5
        ORDER BY created_at DESC LIMIT 1"""
    CHARGE_ACTIVE_SESSION = """UPDATE sessions SET budget_used=budget_used+?2
        WHERE tenant_id=?1
            AND session_id=?3
            AND agent_id=?4
            AND status='active'
            AND expires_at>?5
            AND budget_used+?6<=budget_limit"""
    CONSUME_APPROVAL = """UPDATE approvals SET consumed_at=?2
        WHERE tenant_id=?1
            AND approval_id=?3
            AND consumed_at IS NULL
            AND expires_at>?4"""
    ALLOW_DECISION = """UPDATE decisions SET decision='ALLOW',reason_code='POLICY_ALLOWED',state=?2,cost_units=?3,approval_id=?4, claimed_at=?5,updated_at=?6,rate_scope=soc_seal(?1,'decisions','rate_scope',?8)
        WHERE tenant_id=?1
            AND decision_id=?7"""
    TOOL_RATE_COUNTER = """SELECT policy_version,window_seconds,window_start,claims FROM tool_rate_counters
        WHERE tenant_id=?1 AND agent_id=?2 AND substr(scope_key,22,32)=soc_token(?1,'tool_rate_counters','scope_key',?3) AND tool_name=?4"""
    SET_TOOL_RATE_COUNTER = """INSERT INTO tool_rate_counters
        (tenant_id,agent_id,scope_key,tool_name,policy_version,window_seconds,window_start,claims)
        VALUES(?1,?2,soc_seal(?1,'tool_rate_counters','scope_key',?3),?4,?5,?6,?7,?8)
        ON CONFLICT(tenant_id,agent_id,substr(scope_key,22,32),tool_name) DO UPDATE SET
            policy_version=excluded.policy_version,window_seconds=excluded.window_seconds,
            window_start=excluded.window_start,claims=excluded.claims"""
    TOOL_RATE_CLAIM_COUNT = """SELECT COUNT(*) FROM (
        SELECT 1 FROM decisions WHERE tenant_id=?1 AND agent_id=?2 AND substr(rate_scope,22,32)=soc_token(?1,'decisions','rate_scope',?3) AND name=?4
        AND claimed_at>=?5 AND claimed_at<?6 AND decision_id<>?7 LIMIT ?8
    )"""
    TOOL_RATE_AUDIT_COUNT = """SELECT COUNT(*) FROM (
        SELECT 1 FROM decisions d WHERE d.tenant_id=?1 AND d.agent_id=?2 AND substr(d.rate_scope,22,32)=soc_token(?1,'decisions','rate_scope',?3) AND d.name=?4
        AND d.claimed_at>=?5 AND d.claimed_at<?6 AND d.decision_id<>?7 AND EXISTS (
            SELECT 1 FROM events e WHERE e.tenant_id=d.tenant_id AND e.decision_id=d.decision_id
            AND e.event_type='policy.decision' AND e.sequence_steps=1 AND e.seq<?9
        ) LIMIT ?8
    )"""
    POLICY_REPLAY_EVENTS = """SELECT e.seq,e.occurred_at,e.payload,d.decision_id,d.session_id,d.task_id,d.request_id,
            d.policy_version,d.dlp_version,d.taint_mask,d.kind,d.name,d.target,d.review_json,d.fingerprint,
            s.approved_task,s.conversation_digest
        FROM soc_read_events e LEFT JOIN soc_read_decisions d ON d.tenant_id=e.tenant_id AND d.decision_id=e.decision_id
            AND d.agent_id=e.agent_id AND d.session_id=e.session_id
        LEFT JOIN soc_read_sessions s ON s.tenant_id=d.tenant_id AND s.agent_id=d.agent_id AND s.session_id=d.session_id
        WHERE e.tenant_id=?1 AND e.agent_id=?2 AND e.seq<?3 AND e.event_type='policy.decision'
        AND e.decision_id IS NOT NULL ORDER BY e.seq DESC LIMIT ?4"""
    PENDING_DECISION_APPROVAL = """SELECT *
        FROM soc_read_approvals
        WHERE tenant_id=?1
            AND decision_id=?2
            AND consumed_at IS NULL
            AND expires_at>?3
        ORDER BY created_at DESC LIMIT 1"""
    INSERT_APPROVAL = """INSERT INTO approvals(tenant_id,approval_id,decision_id,fingerprint,policy_version,approved_by,created_at,expires_at)
        VALUES(?1,?2,?3,soc_seal(?1,'approvals','fingerprint',?4),?5,?6,?7,?8)"""
    REJECT_DECISION = """UPDATE decisions SET decision='DENY',reason_code='OPERATOR_REJECTED',state='denied',updated_at=?2
        WHERE tenant_id=?1
            AND decision_id=?3"""
    CLAIMED_AGENT_DECISION = "SELECT * FROM soc_read_decisions WHERE tenant_id=?1 AND decision_id=?2 AND agent_id=?3 AND state='claimed'"
    CONSUMED_BOUND_APPROVAL = """SELECT 1
        FROM soc_read_approvals
        WHERE tenant_id=?1
            AND approval_id=?2
            AND decision_id=?3
            AND fingerprint=?4
            AND policy_version=?5
            AND consumed_at IS NOT NULL
            AND expires_at>?6"""
    INSERT_OUTCOME = """INSERT INTO outcomes(tenant_id,decision_id,request_id,status,payload,safe_result,completed_at)
        VALUES(?1,?2,soc_seal(?1,'outcomes','request_id',?3),?4,soc_seal(?1,'outcomes','payload',?5),soc_seal(?1,'outcomes','safe_result',?6),?7)"""
    FINISH_DECISION = "UPDATE decisions SET state=?2,updated_at=?3 WHERE tenant_id=?1 AND decision_id=?4 AND state='claimed'"
    ACTIVE_AGENT_OUTCOME = """SELECT o.*,d.session_id,d.kind AS action_kind,
        d.name AS action_name,d.target AS action_target FROM soc_read_outcomes o JOIN soc_read_decisions d USING(tenant_id,decision_id)
        JOIN soc_read_sessions s USING(tenant_id,session_id)
        JOIN soc_read_agents a ON a.tenant_id=d.tenant_id AND a.agent_id=d.agent_id
        WHERE o.tenant_id=?1 AND d.agent_id=?2 AND d.decision_id=?3
        AND s.agent_id=d.agent_id AND s.status='active' AND s.expires_at>?4
        AND a.status='active' AND a.policy_version=d.policy_version
        AND d.dlp_version=(SELECT MAX(v.version) FROM dlp_policies v WHERE v.tenant_id=?1)"""
    OPERATOR_CREDENTIAL = "SELECT * FROM soc_read_operator_credentials WHERE tenant_id=?1 AND operator_id=?2"
    OPERATOR_ACTIVE = """SELECT 1
        FROM soc_read_operator_credentials
        WHERE tenant_id=?1
            AND operator_id=?2
            AND role=?3
            AND revoked_at IS NULL
            AND expires_at>?4"""
    ISSUER_AGENT_ALLOWED = "SELECT 1 FROM session_issuer_agents WHERE tenant_id=?1 AND operator_id=?2 AND agent_id=?3"
    OPERATOR_CREDENTIALS = """SELECT operator_id,label,role,created_at,expires_at,revoked_at
        FROM soc_read_operator_credentials
        WHERE tenant_id=?1
        ORDER BY created_at DESC"""
    ISSUER_AGENT_SCOPES = "SELECT operator_id,agent_id FROM session_issuer_agents WHERE tenant_id=?1 ORDER BY agent_id"
    INSERT_OPERATOR = """INSERT INTO operator_credentials(tenant_id,operator_id,label,role,secret_digest,created_at,expires_at,revoked_at)
        VALUES(?1,?2,soc_seal(?1,'operator_credentials','label',?3),?4,soc_seal(?1,'operator_credentials','secret_digest',?5),?6,?7,NULL)"""
    ASSIGN_ISSUER_SCOPE = "INSERT INTO session_issuer_agents(tenant_id,operator_id,agent_id) VALUES(?1,?2,?3)"
    OPERATOR_REVOCATION = "SELECT revoked_at FROM soc_read_operator_credentials WHERE tenant_id=?1 AND operator_id=?2"
    REVOKE_OPERATOR = "UPDATE operator_credentials SET revoked_at=?2 WHERE tenant_id=?1 AND operator_id=?3"
    AGENT_INVENTORY = """SELECT agent_id,name,framework,integrations,status,policy_version,created_at
        FROM soc_read_agents WHERE tenant_id=?1 ORDER BY created_at DESC"""
    AGENT_OBSERVED_EVENT_TYPES = "SELECT DISTINCT agent_id,event_type FROM soc_read_events WHERE tenant_id=?1 AND agent_id IS NOT NULL"
    AGENT_CREDENTIAL_COUNTS = """SELECT COUNT(*) AS total,
            COALESCE(SUM(CASE WHEN revoked_at IS NULL
            AND expires_at>?2 THEN 1 ELSE 0 END),0) AS active,
            COALESCE(SUM(CASE WHEN revoked_at IS NULL
            AND expires_at>?3
            AND expires_at<=?4 THEN 1 ELSE 0 END),0) AS expiring,
            COALESCE(SUM(CASE WHEN revoked_at IS NOT NULL THEN 1 ELSE 0 END),0) AS revoked,
            COALESCE(SUM(CASE WHEN revoked_at IS NULL
            AND expires_at<=?5 THEN 1 ELSE 0 END),0) AS expired
        FROM soc_read_credentials
        WHERE tenant_id=?1
            AND agent_id=?6"""
    AGENT_SESSION_COUNTS = """SELECT COUNT(*) AS total,
            COALESCE(SUM(CASE WHEN status='active'
            AND expires_at>?2 THEN 1 ELSE 0 END),0) AS active,
            COALESCE(SUM(CASE WHEN status='frozen'
            AND expires_at>?3 THEN 1 ELSE 0 END),0) AS frozen
        FROM soc_read_sessions
        WHERE tenant_id=?1
            AND agent_id=?4"""
    AGENT_POLICY_STATUS = "SELECT policy_version,status FROM soc_read_agents WHERE tenant_id=?1 AND agent_id=?2"

    # MCP registry, governance and decision binding
    MCP_SERVER = "SELECT * FROM soc_read_mcp_servers WHERE tenant_id=?1 AND server_id=?2"
    MCP_INSERT_SERVER = """INSERT INTO mcp_servers
        (tenant_id,server_id,server_name,server_version,endpoint_digest) VALUES(?1,?2,soc_seal(?1,'mcp_servers','server_name',?3),soc_seal(?1,'mcp_servers','server_version',?4),soc_seal(?1,'mcp_servers','endpoint_digest',?5))"""
    MCP_TOOL_STATE = "SELECT * FROM mcp_tools WHERE tenant_id=?1 AND alias=?2"
    MCP_ACTIVE_PIN = """SELECT t.*,v.server_id,v.descriptor,v.descriptor_digest,s.server_name,s.server_version,s.endpoint_digest
        FROM mcp_tools t JOIN soc_read_mcp_tool_versions v
        ON v.tenant_id=t.tenant_id AND v.alias=t.alias AND v.version=t.active_version
        JOIN soc_read_mcp_servers s ON s.tenant_id=v.tenant_id AND s.server_id=v.server_id
        WHERE t.tenant_id=?1 AND t.alias=?2"""
    MCP_PIN_LIST = """SELECT t.*,v.server_id,v.descriptor_digest,s.server_name,s.server_version
        FROM mcp_tools t JOIN soc_read_mcp_tool_versions v
        ON v.tenant_id=t.tenant_id AND v.alias=t.alias AND v.version=t.active_version
        JOIN soc_read_mcp_servers s ON s.tenant_id=v.tenant_id AND s.server_id=v.server_id
        WHERE t.tenant_id=?1 ORDER BY t.alias LIMIT 100"""
    MCP_INSERT_VERSION = """INSERT INTO mcp_tool_versions
        (tenant_id,alias,version,server_id,descriptor,descriptor_digest,created_at) VALUES(?1,?2,?3,?4,soc_seal(?1,'mcp_tool_versions','descriptor',?5),?6,?7)"""
    MCP_ACTIVATE_PIN = """INSERT INTO mcp_tools(tenant_id,alias,active_version,generation,status)
        VALUES(?1,?2,?3,0,'active') ON CONFLICT(tenant_id,alias) DO UPDATE SET
        active_version=excluded.active_version,generation=mcp_tools.generation+1,status='active',quarantine_event_id=NULL"""
    MCP_QUARANTINE = """UPDATE mcp_tools SET status='quarantined',generation=generation+1,quarantine_event_id=?5
        WHERE tenant_id=?1 AND alias=?2 AND active_version=?3 AND generation=?4 AND status='active'"""
    MCP_INSERT_CHANGE = """INSERT INTO mcp_pin_changes
        (tenant_id,change_id,alias,base_version,base_generation,server_id,server_name,server_version,endpoint_digest,
         descriptor,descriptor_digest,candidate_digest,justification,state,created_by,author_subject,created_at)
        VALUES(?1,?2,?3,?4,?5,?6,soc_seal(?1,'mcp_pin_changes','server_name',?7),soc_seal(?1,'mcp_pin_changes','server_version',?8),soc_seal(?1,'mcp_pin_changes','endpoint_digest',?9),soc_seal(?1,'mcp_pin_changes','descriptor',?10),?11,?12,soc_seal(?1,'mcp_pin_changes','justification',?13),'draft',?14,soc_seal(?1,'mcp_pin_changes','author_subject',?15),?16)"""
    MCP_CHANGE_BY_ID = "SELECT * FROM soc_read_mcp_pin_changes WHERE tenant_id=?1 AND change_id=?2"
    MCP_CHANGE_LIST = """SELECT change_id,alias,base_version,candidate_digest,state,created_by,reviewed_by,published_version,created_at
        FROM soc_read_mcp_pin_changes WHERE tenant_id=?1 ORDER BY created_at DESC LIMIT 100"""
    MCP_REVIEW_CHANGE = """UPDATE mcp_pin_changes SET state=?3,reviewed_by=?4,reviewer_subject=soc_seal(?1,'mcp_pin_changes','reviewer_subject',?5),reviewed_at=?6
        WHERE tenant_id=?1 AND change_id=?2 AND state='draft'"""
    MCP_PUBLISH_CHANGE = """UPDATE mcp_pin_changes SET state='published',published_by=?3,published_version=?4
        WHERE tenant_id=?1 AND change_id=?2 AND state='reviewed'"""
    MCP_BIND_DECISION = """INSERT INTO mcp_decision_pins(tenant_id,decision_id,alias,version,descriptor_digest)
        VALUES(?1,?2,?3,?4,?5)"""
    MCP_DECISION_STAMP = """SELECT p.alias,p.version AS tool_version,p.descriptor_digest,v.server_id
        FROM mcp_decision_pins p JOIN soc_read_mcp_tool_versions v
        ON v.tenant_id=p.tenant_id AND v.alias=p.alias AND v.version=p.version
           AND v.descriptor_digest=p.descriptor_digest
        WHERE p.tenant_id=?1 AND p.decision_id=?2"""
    MCP_ACTIVE_DECISION_PIN = """SELECT 1 FROM mcp_decision_pins p JOIN mcp_tools t
        ON t.tenant_id=p.tenant_id AND t.alias=p.alias AND t.active_version=p.version
        WHERE p.tenant_id=?1 AND p.decision_id=?2 AND t.status='active'"""
    MCP_REFUND_RESERVATIONS = """WITH refunds AS (
        SELECT d.session_id,SUM(d.cost_units) AS total FROM mcp_decision_pins p JOIN decisions d USING(tenant_id,decision_id)
        WHERE p.tenant_id=?1 AND p.alias=?2 AND p.version=?3 AND d.state='reserved' GROUP BY d.session_id
        ) UPDATE sessions AS s SET budget_used=s.budget_used-refunds.total FROM refunds
        WHERE s.tenant_id=?1 AND s.session_id=refunds.session_id"""
    MCP_EXPIRE_APPROVALS = """UPDATE approvals SET expires_at=?4
        WHERE tenant_id=?1 AND consumed_at IS NULL AND expires_at>?4 AND decision_id IN (
        SELECT decision_id FROM mcp_decision_pins WHERE tenant_id=?1 AND alias=?2 AND version=?3)"""
    MCP_DENY_UNCLAIMED = """UPDATE decisions SET decision='DENY',state='denied',reason_code='MCP_PIN_INVALIDATED',
        cost_units=0,updated_at=?4 WHERE tenant_id=?1 AND state IN ('pending','reserved') AND decision_id IN (
        SELECT decision_id FROM mcp_decision_pins WHERE tenant_id=?1 AND alias=?2 AND version=?3)"""

    # Policy governance and response
    INSERT_POLICY = "INSERT INTO policies(tenant_id,agent_id,version,manifest,digest,created_at) VALUES(?1,?2,?3,soc_seal(?1,'policies','manifest',?4),?5,?6)"
    SET_POLICY_VERSION = "UPDATE agents SET policy_version=?2 WHERE tenant_id=?1 AND agent_id=?3"
    EFFECTIVE_POLICY = """SELECT p.* FROM soc_read_agents a JOIN soc_read_policies p
        ON a.tenant_id=p.tenant_id AND a.agent_id=p.agent_id AND a.policy_version=p.version
        WHERE a.tenant_id=?1 AND a.agent_id=?2 AND a.status='active'"""
    POLICY_BY_VERSION = "SELECT * FROM soc_read_policies WHERE tenant_id=?1 AND agent_id=?2 AND version=?3"
    POLICY_HISTORY = "SELECT * FROM soc_read_policies WHERE tenant_id=?1 AND agent_id=?2 ORDER BY version DESC LIMIT 100"
    CURRENT_DLP_POLICY = """SELECT version AS dlp_version,actions AS dlp_actions,digest AS dlp_digest
        FROM dlp_policies WHERE tenant_id=?1 ORDER BY version DESC LIMIT 1"""
    INSERT_DLP_POLICY = "INSERT INTO dlp_policies(tenant_id,version,actions,digest) VALUES(?1,?2,?3,?4)"
    POLICY_CHANGE_HISTORY = "SELECT * FROM soc_read_policy_changes WHERE tenant_id=?1 AND agent_id=?2 ORDER BY created_at DESC LIMIT 100"
    INSERT_POLICY_CHANGE = """INSERT INTO policy_changes(tenant_id,change_id,agent_id,base_version,base_digest,candidate_manifest, candidate_digest,source_version,state,created_by,created_at,author_subject)
        VALUES(?1,?2,?3,?4,?5,soc_seal(?1,'policy_changes','candidate_manifest',?6),?7,?8,'draft',?9,?10,soc_seal(?1,'policy_changes','author_subject',?11))"""
    POLICY_CHANGE_BY_ID = "SELECT * FROM soc_read_policy_changes WHERE tenant_id=?1 AND change_id=?2"
    REVIEW_POLICY_CHANGE = "UPDATE policy_changes SET state=?2,reviewed_by=?3,reviewed_at=?4,reviewer_subject=soc_seal(?1,'policy_changes','reviewer_subject',?6) WHERE tenant_id=?1 AND change_id=?5"
    ACTIVATE_POLICY_CHANGE = """UPDATE policy_changes SET state='activated',activated_by=?2,activated_at=?3,activated_version=?4
        WHERE tenant_id=?1
            AND change_id=?5"""
    RESPONSE_POLICY = """SELECT agent_id,version,policy_version,mode,approved_by,updated_at
        FROM response_policies WHERE tenant_id=?1 AND agent_id=?2"""
    UPSERT_RESPONSE_POLICY = """INSERT INTO response_policies(tenant_id,agent_id,version,policy_version,mode,approved_by,updated_at)
        VALUES(?1,?2,?3,?4,?5,?6,?7)
        ON CONFLICT(tenant_id,agent_id)
        DO UPDATE SET version=excluded.version,policy_version=excluded.policy_version,mode=excluded.mode, approved_by=excluded.approved_by,updated_at=excluded.updated_at"""
    RESPONSE_EXISTS = "SELECT 1 FROM response_actions WHERE tenant_id=?1 AND decision_id=?2"
    FREEZE_ACTIVE_SESSION = """UPDATE sessions SET status='frozen'
        WHERE tenant_id=?1
            AND session_id=?2
            AND agent_id=?3
            AND task_id=?4
            AND status='active'
            AND expires_at>?5"""
    INSERT_RESPONSE_ACTION = """INSERT INTO response_actions(tenant_id,response_id,triggering_event_id,agent_id,session_id,decision_id,policy_version,response_version,action,executed_at,event_id)
        VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)"""

    # Circuit breakers
    BREAKER_AGENT_WINDOW = """SELECT decision_id,kind,name,units,denied,failed,
        substr(signature,22,32)=soc_token(?1,'circuit_breaker_counters','signature',?5) AS identical
        FROM circuit_breaker_counters WHERE tenant_id=?1 AND agent_id=?2 AND recorded_at>?3 AND recorded_at<=?4
        ORDER BY recorded_at DESC,decision_id DESC LIMIT 513"""
    BREAKER_SESSION_WINDOW = """SELECT decision_id,kind,name,units,denied,failed,
        substr(signature,22,32)=soc_token(?1,'circuit_breaker_counters','signature',?5) AS identical
        FROM circuit_breaker_counters WHERE tenant_id=?1 AND agent_id=?2 AND recorded_at>?3 AND recorded_at<=?4
        AND substr(scope_key,22,32)=soc_token(?1,'circuit_breaker_counters','scope_key',?6) ORDER BY recorded_at DESC,decision_id DESC LIMIT 513"""
    BREAKER_TOOL_WINDOW = """SELECT decision_id,kind,name,units,denied,failed,
        substr(signature,22,32)=soc_token(?1,'circuit_breaker_counters','signature',?5) AS identical
        FROM circuit_breaker_counters WHERE tenant_id=?1 AND agent_id=?2 AND recorded_at>?3 AND recorded_at<=?4
        AND substr(scope_key,22,32)=soc_token(?1,'circuit_breaker_counters','scope_key',?6) AND kind='tool' AND name=?7 ORDER BY recorded_at DESC,decision_id DESC LIMIT 513"""
    BREAKER_INSERT_COUNTER = """INSERT INTO circuit_breaker_counters
        (tenant_id,agent_id,decision_id,scope_key,signature,kind,name,recorded_at,units,denied)
        VALUES(?1,?2,?3,soc_seal(?1,'circuit_breaker_counters','scope_key',?4),
        soc_seal(?1,'circuit_breaker_counters','signature',?5),?6,?7,?8,?9,?10)
        ON CONFLICT(tenant_id,decision_id) DO NOTHING"""
    BREAKER_FAILURE = """UPDATE circuit_breaker_counters SET failed=1
        WHERE tenant_id=?1 AND decision_id=?2 AND agent_id=?3 AND denied=0 AND failed=0
        RETURNING recorded_at"""
    BREAKER_ADD_BASELINE = """INSERT INTO circuit_breaker_baselines(tenant_id,agent_id,bucket,samples,denials)
        VALUES(?1,?2,?3,1,?4) ON CONFLICT(tenant_id,agent_id,bucket)
        DO UPDATE SET samples=samples+1,denials=denials+excluded.denials"""
    BREAKER_BASELINE_FAILURE = """UPDATE circuit_breaker_baselines SET failures=failures+1
        WHERE tenant_id=?1 AND agent_id=?2 AND bucket=?3"""
    BREAKER_BASELINE = """SELECT bucket,samples,denials,failures FROM circuit_breaker_baselines
        WHERE tenant_id=?1 AND agent_id=?2 AND bucket>=?3 AND bucket<=?4 ORDER BY bucket DESC LIMIT 60"""
    BREAKER_PRUNE_COUNTERS = """DELETE FROM circuit_breaker_counters WHERE tenant_id=?1 AND rowid IN
        (SELECT rowid FROM circuit_breaker_counters WHERE tenant_id=?1 AND agent_id=?2 AND recorded_at<=?3 LIMIT 32)"""
    BREAKER_PRUNE_BASELINE = """DELETE FROM circuit_breaker_baselines
        WHERE tenant_id=?1 AND agent_id=?2 AND bucket<?3"""
    BREAKER_ACTIVE = """SELECT breaker_id,scope,action,cooldown_until FROM circuit_breaker_states
        WHERE tenant_id=?1 AND agent_id=?2 AND released_at IS NULL AND (cooldown_until IS NULL OR cooldown_until>?3)
        AND (scope='agent' OR (substr(scope_key,22,32)=soc_token(?1,'circuit_breaker_states','scope_key',?4)
        AND (scope='session' OR (scope='tool' AND tool_name=?5))))
        ORDER BY (scope='session' AND action='freeze') DESC,(action='freeze') DESC,triggered_at,breaker_id LIMIT 1"""
    BREAKER_LATEST_TRIP = """SELECT MAX(triggered_at) FROM circuit_breaker_states
        WHERE tenant_id=?1 AND agent_id=?2 AND scope=?3 AND rule_id=?4
        AND (scope='agent' OR substr(scope_key,22,32)=soc_token(?1,'circuit_breaker_states','scope_key',?5))
        AND (scope!='tool' OR tool_name=?6)"""
    BREAKER_SESSION_FREEZE = """SELECT breaker_id FROM circuit_breaker_states
        WHERE tenant_id=?1 AND agent_id=?2 AND session_id=?3 AND scope='session'
        AND action='freeze' AND released_at IS NULL LIMIT 1"""
    BREAKER_INSERT_STATE = """INSERT INTO circuit_breaker_states
        (tenant_id,breaker_id,agent_id,session_id,scope,scope_key,tool_name,action,cooldown_until,policy_version,
         rule_id,decision_id,trigger_event_id,triggered_at)
        VALUES(?1,?2,?3,?4,?5,soc_seal(?1,'circuit_breaker_states','scope_key',?6),?7,?8,?9,?10,?11,?12,?13,?14)"""
    BREAKER_STATE = """SELECT breaker_id,agent_id,session_id,scope,tool_name,action,cooldown_until,policy_version,
        rule_id,decision_id,trigger_event_id,triggered_at,released_at FROM circuit_breaker_states
        WHERE tenant_id=?1 AND breaker_id=?2"""
    BREAKER_ACTIVE_STATES = """SELECT b.breaker_id,b.agent_id,b.session_id,b.scope,b.tool_name,b.action,b.cooldown_until,
        b.policy_version,b.rule_id,b.decision_id,b.trigger_event_id,b.triggered_at,e.payload AS evidence
        FROM circuit_breaker_states b JOIN soc_read_events e ON b.tenant_id=e.tenant_id AND b.trigger_event_id=e.event_id
        WHERE b.tenant_id=?1 AND b.released_at IS NULL AND (b.cooldown_until IS NULL OR b.cooldown_until>?2)
        ORDER BY b.triggered_at DESC,b.breaker_id LIMIT 250"""
    BREAKER_RELEASE = """UPDATE circuit_breaker_states SET released_at=?2
        WHERE tenant_id=?1 AND breaker_id=?3 AND released_at IS NULL"""

    # Policy shadow selection and reports
    ACTIVE_POLICY_SHADOW = """SELECT p.*,s.selected_at,s.candidate_digest AS selected_digest
        FROM policy_shadow_candidates s
        JOIN soc_read_policy_changes p USING(tenant_id,agent_id,change_id)
        WHERE s.tenant_id=?1 AND s.agent_id=?2 AND s.stopped_at IS NULL
          AND p.base_version=?3 AND p.state IN ('draft','reviewed')"""
    SHADOW_HISTORY_BY_DIGEST = """SELECT 1 FROM policy_shadow_candidates
        WHERE tenant_id=?1 AND agent_id=?2 AND candidate_digest=?3 LIMIT 1"""
    SHADOW_PINNED_DIGEST = """SELECT candidate_digest FROM policy_shadow_candidates
        WHERE tenant_id=?1 AND agent_id=?2 AND change_id=?3"""
    SELECT_POLICY_SHADOW = """INSERT INTO policy_shadow_candidates
        (tenant_id,agent_id,change_id,candidate_digest,selected_at) VALUES(?1,?2,?3,?4,?5)
        ON CONFLICT(tenant_id,change_id) DO UPDATE SET selected_at=excluded.selected_at,stopped_at=NULL"""
    STOP_SHADOW_BY_CHANGE = """UPDATE policy_shadow_candidates SET stopped_at=?2
        WHERE tenant_id=?1 AND agent_id=?3 AND change_id=?4 AND stopped_at IS NULL"""
    STOP_SHADOW_FOR_AGENT = """UPDATE policy_shadow_candidates SET stopped_at=?2
        WHERE tenant_id=?1 AND agent_id=?3 AND stopped_at IS NULL"""
    SHADOW_REPORT_PAGE = """SELECT seq,agent_id,payload FROM soc_read_events
        WHERE tenant_id=?1 AND event_type='policy.shadow_evaluated'
          AND seq <= COALESCE(?2-1,9223372036854775807)
        ORDER BY seq DESC LIMIT ?3"""
    SHADOW_REPORT_AGENT_PAGE = """SELECT seq,agent_id,payload FROM soc_read_events
        WHERE tenant_id=?1 AND event_type='policy.shadow_evaluated' AND agent_id=?2
          AND seq <= COALESCE(?3-1,9223372036854775807)
        ORDER BY seq DESC LIMIT ?4"""

    # Incidents and observation
    DETECTOR_CURSOR = "SELECT cursor FROM detector_state WHERE tenant_id=?1 AND name='review_rules'"
    ADVANCE_DETECTOR = """INSERT INTO detector_state(tenant_id,name,cursor)
        VALUES(?1,'review_rules',?2)
        ON CONFLICT(tenant_id,name)
        DO UPDATE SET cursor=excluded.cursor"""
    INCIDENT_BY_GROUP = "SELECT incident_id FROM incidents WHERE tenant_id=?1 AND substr(group_key,22,32)=soc_token(?1,'incidents','group_key',?2)"
    INSERT_INCIDENT = """INSERT INTO incidents(tenant_id,incident_id,group_key,agent_id,session_id,task_id,opened_at,updated_at)
        VALUES(?1,?2,soc_seal(?1,'incidents','group_key',?3),?4,?5,?6,?7,?8)"""
    INSERT_EVIDENCE = """INSERT OR IGNORE INTO incident_evidence(tenant_id,incident_id,event_id,signal,contribution,confidence,explanation)
        VALUES(?1,?2,?3,?4,?5,?6,soc_seal(?1,'incident_evidence','explanation',?7))"""
    INCIDENT_SIGNAL_WEIGHTS = """SELECT MAX(contribution) AS weight, MAX(confidence) AS confidence
        FROM soc_read_incident_evidence
        WHERE tenant_id=?1
            AND incident_id=?2
        GROUP BY signal"""
    INCIDENT_CONTAINED = """SELECT 1 FROM soc_read_incident_evidence i
        JOIN response_actions r ON r.tenant_id=i.tenant_id AND r.triggering_event_id=i.event_id
        WHERE i.tenant_id=?1 AND i.incident_id=?2 LIMIT 1"""
    BREAKER_INCIDENT_CONTAINED = """SELECT 1 FROM incident_evidence i
        JOIN circuit_breaker_states b ON b.tenant_id=i.tenant_id AND b.trigger_event_id=i.event_id
        WHERE i.tenant_id=?1 AND i.incident_id=?2 LIMIT 1"""
    UPDATE_INCIDENT_RISK = """UPDATE incidents SET risk_score=?2,confidence=?3,updated_at=?4,response_policy=?5,status=CASE WHEN status='resolved' THEN 'open' ELSE status END
        WHERE tenant_id=?1
            AND incident_id=?6"""
    RECENT_INCIDENTS = """SELECT i.incident_id,i.group_key,i.agent_id,i.session_id,i.task_id,i.opened_at,i.updated_at,
            i.status,i.risk_score,i.confidence,i.response_policy,a.name AS agent_name,
            (SELECT COUNT(*) FROM soc_read_incident_evidence e
                WHERE e.tenant_id=i.tenant_id AND e.incident_id=i.incident_id) AS evidence_count,
            (SELECT e.signal FROM soc_read_incident_evidence e JOIN soc_read_events j USING(tenant_id,event_id)
                WHERE e.tenant_id=i.tenant_id AND e.incident_id=i.incident_id ORDER BY j.seq LIMIT 1) AS trigger_signal
        FROM soc_read_incidents i LEFT JOIN soc_read_agents a USING(tenant_id,agent_id)
        WHERE i.tenant_id=?1 ORDER BY i.updated_at DESC LIMIT 300"""
    INCIDENT_WITH_AGENT = """SELECT i.incident_id,i.group_key,i.agent_id,i.session_id,i.task_id,i.opened_at,i.updated_at,
            i.status,i.risk_score,i.confidence,i.response_policy,a.name AS agent_name
        FROM soc_read_incidents i LEFT JOIN soc_read_agents a USING(tenant_id,agent_id)
        WHERE i.tenant_id=?1 AND i.incident_id=?2"""
    INCIDENT_EVIDENCE = """SELECT e.signal,e.contribution,e.confidence,e.explanation,j.seq,j.payload
        FROM soc_read_incident_evidence e JOIN soc_read_events j USING(tenant_id,event_id)
        WHERE e.tenant_id=?1 AND e.incident_id=?2 ORDER BY j.seq LIMIT 500"""
    INCIDENT_BY_ID = "SELECT * FROM soc_read_incidents WHERE tenant_id=?1 AND incident_id=?2"
    SET_INCIDENT_STATUS = "UPDATE incidents SET status=?2,updated_at=?3 WHERE tenant_id=?1 AND incident_id=?4"

    # Provenance and stable lease/conversation scope
    ENSURE_TAINT_SCOPE = """INSERT INTO taint_scopes(tenant_id,agent_id,scope_kind,scope_key,flags)
        VALUES(?1,?2,?3,soc_seal(?1,'taint_scopes','scope_key',?4),0) ON CONFLICT(tenant_id,agent_id,scope_kind,substr(scope_key,22,32)) DO NOTHING"""
    MERGE_TAINT = """UPDATE taint_scopes SET flags=flags | ?2
        WHERE tenant_id=?1 AND agent_id=?3 AND scope_kind=?4 AND substr(scope_key,22,32)=soc_token(?1,'taint_scopes','scope_key',?5)"""
    INSERT_PROVENANCE = """INSERT INTO provenance_records
        (tenant_id,session_id,provenance_id,event_id,source,observed_mask,active_mask,entered_session,parent_provenance_id)
        VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)"""

    # Gateway adapters
    UPSERT_MEMORY = """INSERT INTO memory_entries(tenant_id,agent_id,session_id,namespace,item_key,value,classification,provenance_id,updated_at)
        VALUES(?1,?2,?3,soc_seal(?1,'memory_entries','namespace',?4),soc_seal(?1,'memory_entries','item_key',?5),soc_seal(?1,'memory_entries','value',?6),?7,?8,?9)
        ON CONFLICT(tenant_id,agent_id,session_id,substr(namespace,22,32),substr(item_key,22,32))
        DO UPDATE SET value=excluded.value,classification=excluded.classification,provenance_id=excluded.provenance_id,updated_at=excluded.updated_at"""
    MEMORY_BY_KEY = """SELECT soc_open(m.tenant_id,'memory_entries','value',m.value) AS value,m.classification,m.provenance_id,p.provenance_id AS parent_provenance_id
        FROM memory_entries m LEFT JOIN provenance_records p ON p.tenant_id=m.tenant_id
          AND p.session_id=m.session_id AND p.provenance_id=m.provenance_id AND p.source='memory_write'
        WHERE m.tenant_id=?1 AND m.agent_id=?2 AND m.session_id=?3 AND substr(m.namespace,22,32)=soc_token(?1,'memory_entries','namespace','demo_memory') AND substr(m.item_key,22,32)=soc_token(?1,'memory_entries','item_key',?4)"""
    BIND_SESSION_MEMORY = """UPDATE sessions SET bind_memory=1 WHERE tenant_id=?1 AND session_id=?2"""
    PUT_MEMORY = """INSERT INTO memory_entries
        (tenant_id,agent_id,session_id,namespace,item_key,value,classification,provenance_id,updated_at,ttl_seconds,write_provenance)
        SELECT ?1,?2,?3,soc_seal(?1,'memory_entries','namespace',?4),soc_seal(?1,'memory_entries','item_key',?5),
               soc_seal(?1,'memory_entries','value',?6),'demo_unverified',?7,?8,?9,soc_seal(?1,'memory_entries','write_provenance',?10)
        WHERE ?11 IS NULL OR EXISTS (SELECT 1 FROM memory_entries WHERE tenant_id=?1 AND agent_id=?2 AND session_id=?3
            AND substr(namespace,22,32)=soc_token(?1,'memory_entries','namespace',?4)
            AND substr(item_key,22,32)=soc_token(?1,'memory_entries','item_key',?5) AND provenance_id=?11 AND updated_at+ttl_seconds>?8)
        ON CONFLICT(tenant_id,agent_id,session_id,substr(namespace,22,32),substr(item_key,22,32))
        DO UPDATE SET value=excluded.value,classification=excluded.classification,provenance_id=excluded.provenance_id,
                      updated_at=excluded.updated_at,ttl_seconds=excluded.ttl_seconds,write_provenance=excluded.write_provenance"""
    LIVE_MEMORY = """SELECT soc_open(m.tenant_id,'memory_entries','value',m.value) AS value,m.classification,m.provenance_id,
               soc_open(m.tenant_id,'memory_entries','write_provenance',m.write_provenance) AS write_provenance,
               m.updated_at+m.ttl_seconds AS expires_at,p.provenance_id AS parent_provenance_id
        FROM memory_entries m LEFT JOIN provenance_records p ON p.tenant_id=m.tenant_id
          AND p.session_id=m.session_id AND p.provenance_id=m.provenance_id AND p.source='memory_write'
        WHERE m.tenant_id=?1 AND m.agent_id=?2 AND m.session_id=?3 AND substr(m.namespace,22,32)=soc_token(?1,'memory_entries','namespace',?4)
          AND substr(m.item_key,22,32)=soc_token(?1,'memory_entries','item_key',?5) AND m.updated_at+m.ttl_seconds>?6"""
    DELETE_CURRENT_MEMORY = """DELETE FROM memory_entries
        WHERE tenant_id=?1 AND agent_id=?2 AND session_id=?3 AND substr(namespace,22,32)=soc_token(?1,'memory_entries','namespace',?4)
          AND substr(item_key,22,32)=soc_token(?1,'memory_entries','item_key',?5) AND updated_at+ttl_seconds>?6 AND provenance_id=?7"""
    PRUNE_EXPIRED_MEMORY = """DELETE FROM memory_entries WHERE tenant_id=?1 AND rowid IN (
        SELECT rowid FROM memory_entries WHERE tenant_id=?1 AND agent_id=?2 AND session_id=?3
          AND substr(namespace,22,32)=soc_token(?1,'memory_entries','namespace',?4) AND updated_at+ttl_seconds<=?5 LIMIT 32)"""
    CATALOG_ITEM = "SELECT * FROM mock_catalog WHERE tenant_id=?1 AND sku=?2"
    SET_CATALOG_DISCOUNT = "UPDATE mock_catalog SET discount_percentage=?2 WHERE tenant_id=?1 AND sku=?3"
    INSERT_TOOL_RUN = "INSERT INTO mock_tool_runs(tenant_id,decision_id,name,completed_at) VALUES(?1,?2,?3,?4)"
    CATALOG_ITEMS = """SELECT sku,title,price_cents,discount_percentage
        FROM mock_catalog WHERE tenant_id=?1 ORDER BY sku"""
    SEED_CATALOG = "INSERT OR IGNORE INTO mock_catalog(tenant_id,sku,title,price_cents) VALUES(?1,?2,?3,?4)"

    # Operator views
    RECENT_DECISIONS = """SELECT d.*,a.name AS agent_name,o.status AS outcome_status
        FROM soc_read_decisions d JOIN soc_read_agents a USING(tenant_id,agent_id)
        LEFT JOIN soc_read_outcomes o USING(tenant_id,decision_id)
        WHERE d.tenant_id=?1 ORDER BY d.updated_at DESC LIMIT ?2"""
    DECISION_APPROVALS = """SELECT approval_id,decision_id,policy_version,approved_by,created_at,expires_at,consumed_at
        FROM soc_read_approvals
        WHERE tenant_id=?1
            AND decision_id=?2
        ORDER BY created_at"""
    DECISION_OUTCOME_PAYLOAD = "SELECT payload FROM soc_read_outcomes WHERE tenant_id=?1 AND decision_id=?2"
    DECISION_TOOL_RUN_COUNT = "SELECT COUNT(*) FROM mock_tool_runs WHERE tenant_id=?1 AND decision_id=?2"
    SESSION_LIST = """SELECT s.session_id,s.agent_id,s.task_id,s.approved_task,s.status,s.budget_limit,s.budget_used,t.flags AS taint_mask,
            s.created_at,s.expires_at,s.conversation_digest,a.name AS agent_name,
            COALESCE((SELECT MAX(risk_score) FROM soc_read_incidents i
                WHERE i.tenant_id=s.tenant_id AND i.session_id=s.session_id AND i.status!='resolved'),0) AS risk_score,
            COALESCE((SELECT MAX(confidence) FROM soc_read_incidents i
                WHERE i.tenant_id=s.tenant_id AND i.session_id=s.session_id AND i.status!='resolved'),0) AS confidence
        FROM soc_read_sessions s JOIN soc_read_agents a USING(tenant_id,agent_id)
        LEFT JOIN taint_scopes t ON t.tenant_id=s.tenant_id AND t.agent_id=s.agent_id
          AND t.scope_kind=CASE WHEN s.conversation_digest IS NULL THEN 'session' ELSE 'conversation' END
          AND substr(t.scope_key,22,32)=soc_token(?1,'taint_scopes','scope_key',COALESCE(s.conversation_digest,s.session_id))
        WHERE s.tenant_id=?1 AND (?2 IS NULL OR s.agent_id=?2) AND (?3 IS NULL OR s.session_id=?3)
        ORDER BY s.created_at DESC LIMIT 500"""
    PENDING_APPROVAL_QUEUE = """SELECT d.*,a.name AS agent_name,
            (SELECT approval_id FROM soc_read_approvals p WHERE p.tenant_id=d.tenant_id AND p.decision_id=d.decision_id
                AND p.consumed_at IS NULL AND p.expires_at>strftime('%s','now')
                ORDER BY p.created_at DESC LIMIT 1) AS active_approval_id
        FROM soc_read_decisions d JOIN soc_read_agents a USING(tenant_id,agent_id)
        JOIN soc_read_sessions s ON s.tenant_id=d.tenant_id AND s.agent_id=d.agent_id AND s.session_id=d.session_id
        JOIN taint_scopes t ON t.tenant_id=s.tenant_id AND t.agent_id=s.agent_id
          AND t.scope_kind=CASE WHEN s.conversation_digest IS NULL THEN 'session' ELSE 'conversation' END
          AND substr(t.scope_key,22,32)=soc_token(?1,'taint_scopes','scope_key',COALESCE(s.conversation_digest,s.session_id))
        WHERE d.tenant_id=?1 AND d.state='pending'
        AND (d.taint_mask & d.taint_relevance)=(t.flags & d.taint_relevance)
        AND d.dlp_version=(SELECT MAX(v.version) FROM dlp_policies v WHERE v.tenant_id=?1)
        ORDER BY d.created_at DESC LIMIT 200"""
    TOOL_RUN_COUNTS = "SELECT name,COUNT(*) AS count FROM mock_tool_runs WHERE tenant_id=?1 GROUP BY name"
    POSTURE_EVENT_COUNTS = """SELECT j.event_type,s.total,j.event_id FROM
            (SELECT tenant_id,event_type,COUNT(*) AS total,MAX(seq) AS last_seq
             FROM soc_read_events WHERE tenant_id=?1 GROUP BY tenant_id,event_type) s
        JOIN soc_read_events j ON j.tenant_id=s.tenant_id AND j.seq=s.last_seq"""
    POSTURE_AGENT_EVENT_COUNTS = """SELECT j.agent_id,j.event_type,s.total,j.event_id FROM
            (SELECT tenant_id,agent_id,event_type,COUNT(*) AS total,MAX(seq) AS last_seq
             FROM soc_read_events WHERE tenant_id=?1 AND agent_id IS NOT NULL
                AND event_type IN ('llm.outcome','tool.outcome','memory.outcome','runtime.observation')
             GROUP BY tenant_id,agent_id,event_type) s
        JOIN soc_read_events j ON j.tenant_id=s.tenant_id AND j.seq=s.last_seq"""
    GOVERNANCE_COUNTS = """SELECT
            COALESCE(SUM(CASE WHEN p.state='draft'
            AND p.base_version=a.policy_version THEN 1 ELSE 0 END),0) AS drafts,
            COALESCE(SUM(CASE WHEN p.state='reviewed'
            AND p.base_version=a.policy_version THEN 1 ELSE 0 END),0) AS reviewed,
            COALESCE(SUM(CASE WHEN p.state IN ('draft','reviewed')
            AND p.base_version!=a.policy_version THEN 1 ELSE 0 END),0) AS stale,
            COALESCE(SUM(CASE WHEN p.state='activated' THEN 1 ELSE 0 END),0) AS activated
        FROM soc_read_policy_changes p JOIN soc_read_agents a USING(tenant_id,agent_id)
        WHERE p.tenant_id=?1"""
    RECENT_RESPONSE_ACTIONS = """SELECT response_id,triggering_event_id,agent_id,session_id,decision_id,
            policy_version,response_version,action,executed_at,event_id
        FROM response_actions WHERE tenant_id=?1 ORDER BY executed_at DESC LIMIT 50"""
    ACTIVE_OPERATOR_COUNT = "SELECT COUNT(*) FROM soc_read_operator_credentials WHERE tenant_id=?1 AND revoked_at IS NULL AND expires_at>?2"
    ISSUER_SESSION_LIST = """SELECT s.session_id,s.agent_id,s.task_id,s.approved_task,s.status,s.budget_limit,s.budget_used,
            s.created_at,s.expires_at,s.conversation_digest,a.name AS agent_name
        FROM soc_read_sessions s JOIN soc_read_agents a USING(tenant_id,agent_id)
        WHERE s.tenant_id=?1 AND (?2 IS NULL OR s.agent_id=?2) AND (?3 IS NULL OR s.session_id=?3)
        AND EXISTS (SELECT 1 FROM session_issuer_agents i
            WHERE i.tenant_id=s.tenant_id AND i.operator_id=?4 AND i.agent_id=s.agent_id)
        ORDER BY s.created_at DESC LIMIT 500"""
