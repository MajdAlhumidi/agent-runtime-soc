import type {OperatorIdentity} from './api';

export type Agent = {
  agent_id: string; name: string; framework: string; integrations: string[];
  observed_paths: string[]; status: string; policy_version: number;
};
export type Session = {
  session_id: string; agent_id: string; agent_name: string; task_id: string; approved_task: string;
  status: string; expires_at: number; budget_used: number; budget_limit: number; risk_score: number; confidence: number;
  taint?: TaintLabel[];
};
export type TaintLabel = 'untrusted_external' | 'sensitive';
export type EventRecord = {
  seq: number; event_id: string; occurred_at: number; event_type: string; source: string;
  actor_type: string; actor_id?: string | null; agent_id: string | null; session_id: string | null;
  task_id: string | null; request_id: string | null; decision_id: string | null;
  decision: string | null; reason_code: string | null; policy_version: number | null;
  details: Record<string, unknown>;
};
export type Pending = {
  delegated?: boolean;
  decision_id: string; request_id: string; agent_name: string; session_id: string; name: string;
  target: string; policy_version: number; active_approval_id: string | null; created_at: number;
  arguments: Record<string, unknown>; action_fingerprint: string;
  kind?: string; reason_code?: string; dlp_version?: number;
  taint?: TaintLabel[];
};
export type Incident = {
  incident_id: string; agent_name: string | null; session_id: string | null; risk_score: number;
  confidence: number; status: string; response_policy: string; evidence_count: number; updated_at: number;
  trigger_signal?: string | null;
};
export type Evidence = {seq: number; event: EventRecord; signal: string; contribution: number; confidence: number; explanation: string};
export type IncidentDetail = Incident & {evidence: Evidence[]};
export type Decision = {
  decision_id: string; request_id: string; agent_name?: string; agent_id: string; session_id: string;
  task_id: string; name: string; kind: string; target: string; decision: string; state: string;
  reason_code: string; updated_at: number; policy_version: number; cost_units: number;
  approval_id: string | null; outcome_status?: string | null; arguments: Record<string, unknown>; action_fingerprint: string;
  taint?: TaintLabel[];
};
export type Approval = {approval_id: string; expires_at: number; consumed_at: number | null; approved_by: string};
export type Outcome = {
  status: string; reason_code: string; duration_ms: number; output_bytes: number; usage_source: string;
  input_tokens: number | null; output_tokens: number | null; dlp_signal: string; release_status?: string;
};
export type Timeline = {decision: Decision; approvals: Approval[]; outcome: Outcome | null; events: EventRecord[]; confirmed_mock_executions: number | null};
export type Summary = {source: string; summary: string; uncertainty: string; citations: string[]};
export type Health = {status: string; mode: string; external_analyst: boolean; release: string};
export type CircuitBreaker = {
  breaker_id: string;
  agent_id: string;
  session_id: string;
  scope: 'tool' | 'session' | 'agent';
  tool_name: string | null;
  action: 'throttle' | 'freeze';
  cooldown_until: number | null;
  policy_version: number;
  rule_id: string;
  decision_id: string;
  trigger_event_id: string;
  triggered_at: number;
  evidence: { detector?: string; observed?: number; threshold?: number; window_seconds?: number };
};
export type CircuitSnapshot = {server_time: number;items: CircuitBreaker[]};
export type InventoryMetadata = {
  owner_ref: string|null; team_ref: string|null;
  environment: 'unknown'|'development'|'staging'|'production';
  data_sensitivity: 'public'|'internal'|'confidential'|'restricted';
};
export type InventoryLifecycle = 'active'|'suspended'|'retired';
export type InventoryAgent = {
  agent_id: string; name: string; framework: string; integrations: string[]; policy_version: number;
  lifecycle: InventoryLifecycle|null; revision: number|null; circuit_breaker_active: boolean; frozen_session: boolean;
  metadata?: InventoryMetadata; risk?: {tier: 'low'|'medium'|'high'|'critical';score: number;
    minimum_tier: string; factors: {code: string;points: number}[]};
  capabilities?: string[]; mcp_servers?: string[]; observed_obo?: boolean; largest_budget?: number;
  reviewed_policy?: boolean; gate_reason: string|null;
};
export type InventoryPage = {agents: InventoryAgent[];next_after: string|null;signals: EventRecord[]};

export type ConsoleData = {
  breakers: CircuitSnapshot;
  agents: Agent[]; sessions: Session[]; events: EventRecord[]; pending: Pending[];
  incidents: Incident[]; decisions: Decision[]; health: Health | null; me: OperatorIdentity | null;
};
export type Tab = 'Overview' | 'Security Posture' | 'Agents' | 'Inventory' | 'Governance' | 'Identity' | 'Events' | 'Incidents' | 'Approvals' | 'Decisions' | 'Shadow Report';
export type ShadowGroup = 'policy' | 'tool' | 'agent';
export type ShadowReportRow = {
  agent_id: string | null; kind: string | null; action: string | null;
  effective_version: number | null; candidate_version: string | null;
  evaluations: number; differences: number; unavailable: number;
  effective_allow: number; effective_deny: number; effective_require_approval: number;
  would_allow: number; would_deny: number; would_require_approval: number;
};
export type ShadowReport = {
  group_by: ShadowGroup; agent_id: string | null;
  window: {
    oldest_seq: number | null; newest_seq: number | null; has_more: boolean;
    next_before: number | null; scanned: number; skipped: number;
  };
  rows: ShadowReportRow[];
};
export type Drawer = {kind: 'timeline'; value: Timeline} | {kind: 'incident'; value: IncidentDetail} | {kind: 'event'; value: EventRecord};
