"""Deterministic review signals over the durable security event journal."""
import json
from dataclasses import dataclass
from pydantic import ValidationError
from .core import SecurityCore, SocError
from .guardrails import inspect_dlp
from .identity import require_capability
from .schemas import SecurityEvent
from .security import fingerprint, new_id, now
from .ops_log import operational_error
from .storage.statements import Statement


@dataclass(frozen=True)
class Signal:
    category: str
    contribution: int
    confidence: float
    explanation: str


class EventNormalizer:
    @staticmethod
    def normalize(payload: str) -> SecurityEvent:
        return SecurityEvent.model_validate_json(payload)


def evaluate_event(event: SecurityEvent) -> Signal | None:
    if event.event_type == "policy.decision" and event.decision == "DENY":
        if event.reason_code == "BUDGET_EXHAUSTED":
            return Signal("budget_limit", 25, 1.0, "The recorded request exceeded the remaining policy budget.")
        if event.reason_code in {"ACTION_NOT_PERMITTED", "INVALID_OR_UNSUPPORTED_ACTION", "REQUEST_CONFLICT",
                                 "REQUEST_BOUND_TO_PREVIOUS_SESSION", "SESSION_NOT_AVAILABLE", "INVALID_POLICY"}:
            return Signal("authorization_review", 35, 1.0, "The security core recorded a rejected action or invalid authorization context.")
    if event.event_type == "circuit_breaker.triggered" and event.source == "circuit_breakers":
        return Signal("circuit_breaker", 35, 1.0, "A recorded policy circuit breaker contained the selected scope.")
    if event.event_type == "inventory.shadow_signal" and event.source == "agent_inventory":
        reported = event.details.get("channel") == "operator_egress_report"
        return Signal("unmanaged_agent_review", 25, 0.4 if reported else 0.8,
                      "Inventory could not establish a managed agent profile or received an operator egress report.")
    if event.source == "mcp_registry":
        if event.event_type == "mcp.tool_quarantined":
            return Signal("mcp_descriptor_drift", 55, 1.0, "A live MCP identity or descriptor failed its approved pin and the tool was quarantined.")
        if event.event_type in {"mcp.metadata_signal", "mcp.output_signal"}:
            return Signal("mcp_injection_review", 20, 0.4, "MCP text matched a prompt-injection pattern and is available for triage.")
    if event.event_type == "memory.poisoning_signal" and event.source == "memory_gateway":
        return Signal("memory_poisoning_review", 20, 0.4, "A memory operation matched an injection pattern and is available for review.")
    if event.event_type == "auth.rejected":
        return Signal("authentication_review", 20, 1.0, "Authentication did not establish a trusted principal.")
    if event.event_type in {"tool.outcome", "llm.outcome", "memory.outcome"} and event.details.get("status") == "UNKNOWN":
        return Signal("outcome_uncertainty", 30, 1.0, "A claimed operation has an uncertain recorded outcome. Review before retrying.")
    if event.event_type == "runtime.observation" and event.details.get("result") == "review_requested":
        return Signal("agent_reported_review", 15, 0.4, "The instrumented agent reported a concern. The signal has not been independently verified.")
    if event.event_type == "data.guard_blocked" and event.source == "content_guard":
        return Signal("protected_content", 30, 0.8, "A protected data boundary blocked a recognized sensitive data category. Pattern recognition is not proof of compromise or intent.")
    if event.event_type == "admin.action_rejected" and event.reason_code == "OPERATOR_PERMISSION_REQUIRED":
        return Signal("operator_permission_review", 20, 1.0, "A trusted operator credential lacked the capability required for an administrative operation.")
    return None


class DetectionEngine:
    WINDOW_SECONDS = 900

    def __init__(self, core: SecurityCore):
        self.core = core

    def process_once(self, limit=250):
        if self.core.db.integrity_fault.is_set():
            return 0
        with self.core.db.read_store() as c:
            cursor = c.run(Statement.DETECTOR_CURSOR).fetchone()
            current = cursor[0] if cursor else 0
            if not c.run(Statement.NEW_EVENT_EXISTS, (current,)).fetchone():
                return 0
        with self.core.db.write_store() as c:
            cursor = c.run(Statement.DETECTOR_CURSOR).fetchone()
            current = cursor[0] if cursor else 0
            rows = c.run(Statement.EVENTS_ASC, (current, limit)).fetchall()
            for row in rows:
                try:
                    event = EventNormalizer.normalize(row["payload"])
                except ValidationError:
                    operational_error("EVENT_NORMALIZATION_FAILED")
                    continue
                signal = evaluate_event(event)
                if signal:
                    self._correlate(c, event, signal)
            if rows:
                c.run(Statement.ADVANCE_DETECTOR,
                          (rows[-1]["seq"],))
            return len(rows)

    def _correlate(self, c, event, signal):
        group = fingerprint({"agent":event.agent_id, "session":event.session_id, "task":event.task_id,
                             "window":int(event.occurred_at//self.WINDOW_SECONDS)})
        existing = c.run(Statement.INCIDENT_BY_GROUP, (group,)).fetchone()
        incident_id = existing["incident_id"] if existing else new_id()
        if not existing:
            c.run(Statement.INSERT_INCIDENT,
                      (incident_id, group, event.agent_id, event.session_id, event.task_id, event.occurred_at, event.occurred_at))
        inserted = c.run(Statement.INSERT_EVIDENCE,
                            (incident_id, event.event_id, signal.category, signal.contribution, signal.confidence, signal.explanation)).rowcount
        if inserted:
            # Each distinct signal class contributes once per correlation window.
            weights = c.run(Statement.INCIDENT_SIGNAL_WEIGHTS, (incident_id,)).fetchall()
            risk = min(100, sum(row["weight"] for row in weights))
            confidence = max(row["confidence"] for row in weights)
            contained = c.run(Statement.INCIDENT_CONTAINED, (incident_id,)).fetchone()
            if contained is None and self.core.db.circuit_breakers:
                contained = c.run(Statement.BREAKER_INCIDENT_CONTAINED, (incident_id,)).fetchone()
            response = "POLICY_CONTAINMENT_RECORDED" if contained else "REVIEW_REQUIRED"
            c.run(Statement.UPDATE_INCIDENT_RISK,
                      (risk, confidence, now(), response, incident_id))

    def incidents(self):
        self.process_once()
        with self.core.db.read_store() as c:
            rows = c.run(Statement.RECENT_INCIDENTS).fetchall()
            return [inspect_dlp(self.core, dict(row)).value or {} for row in rows]

    def detail(self, incident_id, *, refresh=True, redact=True):
        if refresh:
            self.process_once()
        with self.core.db.read_store() as c:
            row = c.run(Statement.INCIDENT_WITH_AGENT, (incident_id,)).fetchone()
            if not row:
                raise SocError("INCIDENT_NOT_FOUND", 404)
            evidence = c.run(Statement.INCIDENT_EVIDENCE, (incident_id,)).fetchall()
        incident = dict(row)
        if redact:
            incident = inspect_dlp(self.core, incident).value or {}
        review = []
        for item in evidence:
            event = json.loads(item["payload"])
            attributes = {key:item[key] for key in ("signal", "contribution", "confidence", "explanation")}
            if redact:
                event = self.core.events.event_copy(event)
                attributes = inspect_dlp(self.core, attributes).value or {}
            review.append({"seq": item["seq"], "event": event, **attributes})
        return {**incident, "evidence": review}

    def set_status(self, incident_id, status, operator):
        with self.core.db.write_store() as c:
            require_capability(c, operator, "triage")
            row = c.run(Statement.INCIDENT_BY_ID, (incident_id,)).fetchone()
            if not row:
                raise SocError("INCIDENT_NOT_FOUND", 404)
            c.run(Statement.SET_INCIDENT_STATUS, (status, now(), incident_id))
            self.core.events.append(c, event_type="incident.status_changed", source="response", actor_type="operator",
                actor_id=operator.operator_id, agent_id=row["agent_id"], session_id=row["session_id"], task_id=row["task_id"],
                details={"incident_id":incident_id, "status":status})
        return {"incident_id":incident_id, "status":status}
