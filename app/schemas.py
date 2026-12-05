from typing import Annotated, Literal
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, JsonValue, model_validator
from .security import canonical_json
from .delegation import DelegatedGrant, DelegationRequest, Scope, scope_for_action
from .guardrails import validate_identifier
from .sequence_policy import SequencePolicy
from .policy_validation import MAX_POLICY_BYTES, ParameterPolicy


Identifier = Annotated[str, Field(min_length=1, max_length=80, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]*$"), AfterValidator(validate_identifier)]
NonNegative = Annotated[int, Field(strict=True, ge=0, le=1_000_000_000)]
Budget = Annotated[int, Field(strict=True, ge=1, le=1_000_000_000)]
Kind = Literal["tool", "llm", "memory"]
DecisionValue = Literal["ALLOW", "DENY", "REQUIRE_APPROVAL"]
OutcomeValue = Literal["SUCCEEDED", "FAILED", "UNKNOWN"]
TaintLabel = Literal["untrusted_external", "sensitive"]
TrustLabel = Literal["trusted", "untrusted_external", "sensitive"]
TaintEffect = Literal["deny", "require_approval"]
ReportedOrigin = Literal["user_message", "file", "web", "email", "tool_output", "memory", "unknown"]
MEMORY_TTL_DEFAULT = 86_400
MemoryTTL = Annotated[int, Field(strict=True, ge=1, le=604_800)]
MemoryRevision = Annotated[str, Field(pattern=r"^[a-f0-9]{32}$")]


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)
    schema_version: Literal[1] = 1


class TaintCondition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    when_all: list[TaintLabel] = Field(min_length=1, max_length=2)
    effect: TaintEffect

    @model_validator(mode="after")
    def unique_labels(self):
        if len(set(self.when_all)) != len(self.when_all):
            raise ValueError("Taint labels must be unique")
        return self


class PolicyRule(Contract):
    kind: Kind
    name: Identifier
    targets: list[Identifier] = Field(min_length=1, max_length=32)
    tasks: list[Identifier] = Field(min_length=1, max_length=16)
    cost_units: Budget = 1
    require_approval: bool = False
    # Omitted values preserve existing manifest and candidate digests.
    taint_conditions: list[TaintCondition] = Field(default_factory=list, max_length=3, exclude_if=lambda value: not value)
    lethal_trifecta: TaintEffect | None = Field(default=None, exclude_if=lambda value: value is None)
    sequence_policy: SequencePolicy | None = Field(default=None, exclude_if=lambda value: value is None)
    parameter_policy: ParameterPolicy | None = Field(default=None, exclude_if=lambda value: value is None)

    delegated_scopes: tuple[Scope, ...] = Field(default=(), max_length=2, exclude_if=lambda value: not value)

    @model_validator(mode="after")
    def tool_parameter_policy(self):
        if self.parameter_policy is not None and self.kind != "tool":
            raise ValueError("Parameter policies require a tool rule")
        if self.delegated_scopes and (scope_for_action(self.kind, self.name) is None
                or len(set(self.delegated_scopes)) != len(self.delegated_scopes)):
            raise ValueError("Invalid delegated tool scopes")
        return self


class CircuitBreakerRule(Contract):
    id: Identifier
    detector: Literal["loop", "cost_velocity", "behavioral_drift"]
    scope: Literal["tool", "session", "agent"]
    action: Literal["throttle", "freeze"]
    window_seconds: Annotated[int, Field(strict=True, ge=1, le=300)]
    threshold: Budget
    tool_name: Identifier | None = None
    cooldown_seconds: Annotated[int, Field(strict=True, ge=1, le=3600)] | None = None
    loop_match: Literal["identical", "operation", "failures"] = "identical"
    drift_metric: Literal["denials", "failures"] = "denials"
    drift_ratio: Annotated[int, Field(strict=True, ge=2, le=20)] = 2
    minimum_baseline: Annotated[int, Field(strict=True, ge=5, le=512)] = 8

    @model_validator(mode="after")
    def validate_action(self):
        if (self.action == "throttle") != (self.cooldown_seconds is not None):
            raise ValueError("Only throttles require a cooldown")
        if self.detector != "cost_velocity" and not 2 <= self.threshold <= 512:
            raise ValueError("Count thresholds must be between 2 and 512")
        return self


RiskTier = Literal["low", "medium", "high", "critical"]
InventoryLifecycle = Literal["active", "suspended", "retired"]


class RiskControls(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    minimum_tier: RiskTier = "low"
    review_from: Literal["medium", "high", "critical"] | None = None
    budget_ceiling: Budget | None = None


class PolicyManifest(Contract):
    rules: list[PolicyRule] = Field(max_length=64)
    circuit_breakers: tuple[CircuitBreakerRule, ...] = Field(default=(), max_length=6, exclude_if=lambda value: not value)
    risk_controls: RiskControls | None = Field(default=None, exclude_if=lambda value: value is None)

    @model_validator(mode="after")
    def unique_breakers(self):
        if len({rule.id for rule in self.circuit_breakers}) != len(self.circuit_breakers):
            raise ValueError("Circuit-breaker IDs must be unique")
        return self

    @model_validator(mode="after")
    def unique_rules(self):
        keys = [(r.kind, r.name) for r in self.rules]
        if len(keys) != len(set(keys)):
            raise ValueError("Each action kind and name must have a single policy rule")
        # Retain support for old manifests whose optional fields predate this limit.
        if (any(rule.parameter_policy is not None for rule in self.rules)
                and len(canonical_json(self.model_dump(mode="json")).encode("utf-8")) > MAX_POLICY_BYTES):
            raise ValueError("Parameterized manifest exceeds the size limit")
        return self


DLPAction = Literal["mask", "block", "require_approval"]
DLP_VERSION_MAX = 2_147_483_647
DLPVersion = Annotated[int, Field(strict=True, ge=1, le=DLP_VERSION_MAX)]


class DLPPolicyActions(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    api_key: DLPAction
    bearer_credential: DLPAction
    service_token: DLPAction
    private_key: DLPAction
    payment_card: DLPAction
    iban: DLPAction
    email: DLPAction
    phone: DLPAction


class DLPPolicyUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    expected_version: DLPVersion
    actions: DLPPolicyActions


class DLPPolicyView(BaseModel):
    version: DLPVersion
    actions: DLPPolicyActions


class InventoryMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    owner_ref: Identifier | None = None
    team_ref: Identifier | None = None
    environment: Literal["unknown", "development", "staging", "production"] = "unknown"
    data_sensitivity: Literal["public", "internal", "confidential", "restricted"] = "internal"


class InventoryUpdate(Contract):
    expected_revision: Budget
    metadata: InventoryMetadata | None = None
    lifecycle: InventoryLifecycle | None = None

    @model_validator(mode="after")
    def require_update(self):
        if self.metadata is None and self.lifecycle is None:
            raise ValueError("Supply inventory metadata or lifecycle")
        return self


class InventorySignalIntake(Contract):
    observation_ref: Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]
    signal: Literal["unmanaged_llm_egress", "profile_mismatch"]


class AgentCreate(Contract):
    name: Annotated[str, Field(min_length=1, max_length=80)]
    framework: Identifier
    integrations: list[Literal["llm_proxy", "mcp_stdio", "runtime_sdk"]] = Field(default_factory=list, max_length=3)
    policy: PolicyManifest
    inventory: InventoryMetadata | None = Field(default=None, exclude_if=lambda value: value is None)
    credential_ttl_seconds: Annotated[int, Field(strict=True, ge=60, le=31_536_000)] = 86400


class CredentialCreate(Contract):
    ttl_seconds: Annotated[int, Field(strict=True, ge=60, le=31_536_000)] = 86400


class OperatorCreate(Contract):
    label: Identifier
    role: Literal["owner", "analyst", "responder", "viewer", "session_issuer"]
    ttl_seconds: Annotated[int, Field(strict=True, ge=60, le=2_592_000)] = 86400
    allowed_agent_ids: Annotated[list[Identifier], Field(min_length=1, max_length=100)] | None = None

    @model_validator(mode="after")
    def validate_agent_scope(self):
        if (self.role == "session_issuer") != (self.allowed_agent_ids is not None):
            raise ValueError("Session issuers require an explicit agent allowlist")
        return self


class PolicyDraftRequest(Contract):
    expected_version: Annotated[int, Field(strict=True, ge=1)]
    policy: PolicyManifest


class PolicyFile(Contract):
    format: Literal["yaml", "json"]
    content: Annotated[str, Field(strict=True, min_length=1, max_length=MAX_POLICY_BYTES)]


class PolicyFilePreview(PolicyFile):
    limit: Annotated[int, Field(strict=True, ge=1, le=500)] = 100
    before: Annotated[int, Field(strict=True, ge=1, le=9_223_372_036_854_775_807)] = 9_223_372_036_854_775_807


class PolicyPreviewValidation(BaseModel):
    supported: bool
    errors: list[str]
    warnings: list[str]
    rule_count: int
    sequence_predicates: int | None = None


class PolicyRuleChange(BaseModel):
    kind: Kind | Literal["circuit_breaker"]
    name: str
    change: Literal["added", "removed", "modified"]
    before: PolicyRule | CircuitBreakerRule | None
    after: PolicyRule | CircuitBreakerRule | None


class PolicyReplayCounts(BaseModel):
    would_allow: int
    would_deny: int
    would_require_approval: int
    unavailable: int


class PolicyFilePreviewResult(BaseModel):
    operation: Literal["validate", "diff", "dry-run"]
    active_version: int
    candidate_digest: str
    validation: PolicyPreviewValidation
    rule_diff: list[PolicyRuleChange] | None = None
    observations: int | None = None
    results: PolicyReplayCounts | None = None
    before: int | None = None


class PolicyFileDraft(PolicyFile):
    expected_version: Annotated[int, Field(strict=True, ge=1)]


class PolicyRollbackRequest(Contract):
    expected_version: Annotated[int, Field(strict=True, ge=1)]
    source_version: Annotated[int, Field(strict=True, ge=1)]


class PolicyReviewRequest(Contract):
    candidate_digest: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    verdict: Literal["approve", "reject"]


class PolicyActivateRequest(Contract):
    candidate_digest: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    reason: Annotated[str, Field(strict=True, min_length=1, max_length=240)] | None = None

    @model_validator(mode="after")
    def validate_reason(self):
        if self.reason is not None:
            if not self.reason.strip() or not self.reason.isprintable():
                raise ValueError("Use a printable promotion reason")
            self.reason = self.reason.strip()
        return self


class ShadowCandidateRequest(Contract):
    change_id: Identifier
    candidate_digest: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class ShadowCandidateView(BaseModel):
    change_id: str
    candidate_digest: str
    effective_version: int
    candidate_version: str
    selected_at: float


class ResponsePolicyRequest(Contract):
    mode: Literal["manual_review", "freeze_on_budget_exhaustion"]
    expected_policy_version: Annotated[int, Field(strict=True, ge=1)]
    expected_response_version: NonNegative = 0


class SessionCreate(Contract):
    agent_id: Identifier
    approved_task: Identifier
    budget_limit: Budget
    ttl_seconds: Annotated[int, Field(strict=True, ge=60, le=604800)] = 86400
    external_conversation_id: Annotated[str, Field(strict=True, min_length=1, max_length=256)] | None = None
    reuse_active: Annotated[bool, Field(strict=True)] = False
    bind_memory: Annotated[bool, Field(strict=True)] = False
    delegation: DelegationRequest | None = Field(default=None, repr=False, exclude_if=lambda value: value is None)

    @model_validator(mode="after")
    def validate_conversation(self):
        conversation_id = self.external_conversation_id
        if self.reuse_active and conversation_id is None:
            raise ValueError("Reusing a session requires a conversation identifier")
        if conversation_id is not None and (not conversation_id.strip() or not conversation_id.isprintable()):
            raise ValueError("Use a printable opaque conversation identifier")
        return self


class AgentSecurityContext(Contract):
    agent_id: str
    session_id: str
    task_id: str
    approved_task: str
    policy_version: int
    policy_digest: str
    status: Literal["active", "frozen", "closed"]
    budget_limit: int
    budget_used: int
    integrations: list[str]
    taint: list[TaintLabel] = Field(default_factory=list)
    delegation: DelegatedGrant | None = Field(default=None, exclude=True, repr=False)
    delegation_active: bool | None = Field(default=None, exclude_if=lambda value: value is None)


class ActionRequest(Contract):
    session_id: Identifier
    request_id: Identifier
    kind: Kind
    name: Identifier
    target: Identifier
    arguments: dict[str, JsonValue] = Field(default_factory=dict)

    @model_validator(mode="after")
    def bounded_arguments(self):
        try:
            encoded = canonical_json(self.arguments)
        except (ValueError, TypeError, RecursionError) as exc:
            raise ValueError("Invalid action arguments") from exc
        if len(encoded.encode("utf-8")) > 131072:
            raise ValueError("Action arguments exceed the size limit")
        return self


class MCPDecisionPin(BaseModel):
    server_id: str
    tool_version: int
    descriptor_digest: str


class PolicyDecision(Contract):
    decision_id: str | None = None
    request_id: str
    decision: DecisionValue
    reason_code: str
    state: str
    policy_version: int | None = None
    action_fingerprint: str | None = None
    approval_id: str | None = None
    cost_units: int = 0
    budget_remaining: int | None = None
    replayed: bool = False
    mcp: MCPDecisionPin | None = Field(default=None, exclude_if=lambda value: value is None)


class ApprovalRequest(Contract):
    action_fingerprint: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


def _justification(value: str) -> str:
    value = value.strip()
    if not value or not value.isprintable():
        raise ValueError("Use a printable operator justification")
    return value


Justification = Annotated[str, Field(strict=True, min_length=1, max_length=240), AfterValidator(_justification)]


class SessionStateRequest(Contract):
    state: Literal["active", "frozen"]
    justification: Justification | None = None


class CircuitBreakerReleaseRequest(Contract):
    justification: Justification


class SecurityEvent(Contract):
    event_id: str
    occurred_at: float
    event_type: str
    source: str
    actor_type: Literal["agent", "operator", "service", "unauthenticated"]
    actor_id: str | None = None
    agent_id: str | None = None
    session_id: str | None = None
    task_id: str | None = None
    request_id: str | None = None
    decision_id: str | None = None
    policy_version: int | None = None
    decision: DecisionValue | None = None
    reason_code: str | None = None
    details: dict[str, JsonValue] = Field(default_factory=dict)


class AuditVerification(BaseModel):
    status: Literal["verified", "failed"]
    checked_events: int
    baseline_seq: int | None
    last_seq: int | None
    head_digest: str | None
    first_inconsistent_seq: int | None
    scope: Literal["local_unanchored"]
    verified_at: float
    reason_code: str
    writes_blocked: bool
    chain_id: str | None = None
    canonical_versions: list[int] = Field(default_factory=list)


class ToolOutcome(Contract):
    decision_id: str
    request_id: str
    status: OutcomeValue
    reason_code: str
    duration_ms: NonNegative
    output_bytes: NonNegative = 0
    dlp_signal: Literal["NONE_OBSERVED", "REDACTED", "NOT_INSPECTED", "BLOCKED"] = "NOT_INSPECTED"
    release_status: Literal["permitted", "withheld", "not_applicable"] = "not_applicable"
    usage_source: Literal["reported", "estimated", "unavailable"] = "unavailable"
    input_tokens: NonNegative | None = None
    output_tokens: NonNegative | None = None


class ToolCall(Contract):
    session_id: Identifier
    request_id: Identifier
    name: Identifier
    arguments: dict[str, JsonValue]

    @model_validator(mode="after")
    def bounded_arguments(self):
        try:
            if len(canonical_json(self.arguments).encode("utf-8")) > 131072:
                raise ValueError("Tool arguments exceed the size limit")
        except (TypeError, RecursionError) as exc:
            raise ValueError("Invalid tool arguments") from exc
        return self


class CatalogueArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sku: Identifier


class DiscountArgs(CatalogueArgs):
    percentage: Annotated[int, Field(strict=True, ge=1, le=30)]


class MemoryArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    key: Identifier
    value: str | None = Field(default=None, max_length=4096)
    ttl_seconds: MemoryTTL | None = None
    if_revision: MemoryRevision | None = None


class RuntimeObservation(Contract):
    session_id: Identifier
    observation_id: Identifier
    category: Literal["local_tool", "memory_read", "memory_write", "input_review"]
    result: Literal["completed", "failed", "review_requested"]
    byte_count: NonNegative = 0
    content_origin: ReportedOrigin | None = None


class RuntimeIngest(Contract):
    session_id: Identifier
    content: Annotated[str, Field(strict=True, min_length=1, max_length=32000)]
    content_origin: ReportedOrigin | None = None


class ProvenanceReceipt(Contract):
    provenance_id: str
    source: Literal["sdk_input"]
    labels: list[TrustLabel]
    taint: list[TaintLabel]


class MemoryReadRequest(Contract):
    session_id: Identifier
    request_id: Identifier
    key: Identifier


class ReportedMemoryProvenance(BaseModel):
    model_config = ConfigDict(extra="forbid")
    origin: ReportedOrigin | None = None
    source_ref: Identifier | None = None
    trust_label: TrustLabel | None = None


class MemoryWriteRequest(MemoryReadRequest):
    value: Annotated[str, Field(max_length=4096)]
    ttl_seconds: MemoryTTL | None = None
    if_revision: MemoryRevision | None = None
    provenance: ReportedMemoryProvenance | None = Field(default=None, repr=False)


class MemoryDeleteRequest(MemoryReadRequest):
    if_revision: MemoryRevision


class AnalystRequest(Contract):
    external: bool = False


class IncidentStatusRequest(Contract):
    status: Literal["open", "acknowledged", "resolved"]
