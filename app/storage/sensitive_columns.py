"""Protected fields in SQLite and its online backups.

Migration 0011 and key maintenance use this registry to encrypt every non-null
value. The repository exposes the original logical value for audit hashing.
"""

SENSITIVE_COLUMNS_V0011 = {
    "agents": frozenset({"name", "integrations"}),
    "policies": frozenset({"manifest"}),
    "credentials": frozenset({"secret_digest"}),
    "credential_references": frozenset({"locator"}),
    "operator_credentials": frozenset({"label", "secret_digest"}),
    "sessions": frozenset({"approved_task", "conversation_digest"}),
    "taint_scopes": frozenset({"scope_key"}),
    "decisions": frozenset({"request_id", "target", "fingerprint", "review_json", "sequence_binding", "rate_scope"}),
    "approvals": frozenset({"fingerprint"}),
    "events": frozenset({"dedup_key", "payload", "sequence_scope"}),
    "outcomes": frozenset({"request_id", "payload", "safe_result"}),
    "memory_entries": frozenset({"namespace", "item_key", "value"}),
    "policy_changes": frozenset({"candidate_manifest", "author_subject", "reviewer_subject"}),
    "tool_rate_counters": frozenset({"scope_key"}),
    "mcp_servers": frozenset({"server_name", "server_version", "endpoint_digest"}),
    "mcp_tool_versions": frozenset({"descriptor"}),
    "mcp_pin_changes": frozenset({"server_name", "server_version", "endpoint_digest", "descriptor", "justification",
                                  "author_subject", "reviewer_subject"}),
    "incidents": frozenset({"group_key"}),
    "incident_evidence": frozenset({"explanation"}),
}


SENSITIVE_COLUMNS_V0012 = {
    **SENSITIVE_COLUMNS_V0011,
    "decisions": SENSITIVE_COLUMNS_V0011["decisions"] | {"delegation_binding"},
    "session_delegations": frozenset({"grant"}),
}


SENSITIVE_COLUMNS_V0013 = {
    **SENSITIVE_COLUMNS_V0012,
    "memory_entries": SENSITIVE_COLUMNS_V0012["memory_entries"] | {"write_provenance"},
}


SENSITIVE_COLUMNS_V0014 = {
    **SENSITIVE_COLUMNS_V0013,
    "circuit_breaker_counters": frozenset({"scope_key", "signature"}),
    "circuit_breaker_states": frozenset({"scope_key"}),
}


SENSITIVE_COLUMNS_V0015 = {
    **SENSITIVE_COLUMNS_V0014,
    "agent_inventory": frozenset({"metadata"}),
}


SENSITIVE_COLUMNS = SENSITIVE_COLUMNS_V0015
