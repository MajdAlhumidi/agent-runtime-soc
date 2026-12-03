"""Stored values to review for field-level encryption and key rotation.

Index lookups and legacy journal verification depend on some of these values.
The registry inventories them without changing how they are written or hashed.
"""

SENSITIVE_COLUMNS = {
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
