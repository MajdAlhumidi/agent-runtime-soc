"""Deterministic review signals over the durable security event journal."""
import json
from dataclasses import dataclass
from pydantic import ValidationError
from .core import SecurityCore, SocError
from .identity import require_capability
from .schemas import SecurityEvent
from .security import fingerprint, new_id, now
from .ops_log import operational_error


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
    if event.event_type == "auth.rejected":
        return Signal("authentication_review", 20, 1.0, "Authentication did not establish a trusted principal.")
    if event.event_type in {"tool.outcome", "llm.outcome", "memory.outcome"} and event.details.get("status") == "UNKNOWN":
        return Signal("outcome_uncertainty", 30, 1.0, "A claimed operation has an uncertain recorded outcome. Review before retrying.")
    if event.event_type == "runtime.observation" and event.details.get("result") == "review_requested":
        return Signal("agent_reported_review", 15, 0.4, "The instrumented agent reported a concern. The signal has not been independently verified.")
    if event.event_type == "data.guard_blocked" and event.source == "content_guard":
        return Signal("protected_content", 30, 0.8, "A protected data boundary blocked a recognized credential category. Pattern recognition is not proof of compromise or intent.")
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
        with self.core.db.read() as c:
            cursor = c.execute("SELECT cursor FROM detector_state WHERE name='review_rules'").fetchone()
            current = cursor[0] if cursor else 0
            if not c.execute("SELECT 1 FROM events WHERE seq>? LIMIT 1", (current,)).fetchone():
                return 0
        with self.core.db.write() as c:
            cursor = c.execute("SELECT cursor FROM detector_state WHERE name='review_rules'").fetchone()
            current = cursor[0] if cursor else 0
            rows = c.execute("SELECT seq,payload FROM events WHERE seq>? ORDER BY seq LIMIT ?", (current, limit)).fetchall()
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
                c.execute("INSERT INTO detector_state(name,cursor) VALUES('review_rules',?) ON CONFLICT(name) DO UPDATE SET cursor=excluded.cursor",
                          (rows[-1]["seq"],))
            return len(rows)

    def _correlate(self, c, event, signal):
        group = fingerprint({"agent":event.agent_id, "session":event.session_id, "task":event.task_id,
                             "window":int(event.occurred_at//self.WINDOW_SECONDS)})
        existing = c.execute("SELECT incident_id FROM incidents WHERE group_key=?", (group,)).fetchone()
        incident_id = existing["incident_id"] if existing else new_id()
        if not existing:
            c.execute("INSERT INTO incidents(incident_id,group_key,agent_id,session_id,task_id,opened_at,updated_at) VALUES(?,?,?,?,?,?,?)",
                      (incident_id, group, event.agent_id, event.session_id, event.task_id, event.occurred_at, event.occurred_at))
        inserted = c.execute("INSERT OR IGNORE INTO incident_evidence VALUES(?,?,?,?,?,?)",
                            (incident_id, event.event_id, signal.category, signal.contribution, signal.confidence, signal.explanation)).rowcount
        if inserted:
            # Each distinct signal class contributes once per correlation window.
            weights = c.execute("SELECT MAX(contribution) AS weight, MAX(confidence) AS confidence FROM incident_evidence WHERE incident_id=? GROUP BY signal", (incident_id,)).fetchall()
            risk = min(100, sum(row["weight"] for row in weights))
            confidence = max(row["confidence"] for row in weights)
            contained = c.execute("""SELECT 1 FROM incident_evidence i JOIN response_actions r ON r.triggering_event_id=i.event_id
                                      WHERE i.incident_id=? LIMIT 1""", (incident_id,)).fetchone()
            response = "POLICY_CONTAINMENT_RECORDED" if contained else "REVIEW_REQUIRED"
            c.execute("UPDATE incidents SET risk_score=?,confidence=?,updated_at=?,response_policy=?,status=CASE WHEN status='resolved' THEN 'open' ELSE status END WHERE incident_id=?",
                      (risk, confidence, now(), response, incident_id))

    def incidents(self):
        self.process_once()
        with self.core.db.read() as c:
            rows = c.execute("""SELECT i.*,a.name AS agent_name,
                         (SELECT COUNT(*) FROM incident_evidence e WHERE e.incident_id=i.incident_id) AS evidence_count,
                         (SELECT e.signal FROM incident_evidence e JOIN events j USING(event_id)
                            WHERE e.incident_id=i.incident_id ORDER BY j.seq LIMIT 1) AS trigger_signal
                         FROM incidents i LEFT JOIN agents a USING(agent_id) ORDER BY i.updated_at DESC LIMIT 300""").fetchall()
            return [dict(row) for row in rows]

    def detail(self, incident_id):
        self.process_once()
        with self.core.db.read() as c:
            row = c.execute("SELECT i.*,a.name AS agent_name FROM incidents i LEFT JOIN agents a USING(agent_id) WHERE i.incident_id=?", (incident_id,)).fetchone()
            if not row:
                raise SocError("INCIDENT_NOT_FOUND", 404)
            evidence = c.execute("""SELECT e.signal,e.contribution,e.confidence,e.explanation,j.seq,j.payload FROM incident_evidence e
                        JOIN events j USING(event_id) WHERE e.incident_id=? ORDER BY j.seq LIMIT 500""", (incident_id,)).fetchall()
            return {**dict(row), "evidence": [{"seq": item["seq"], "event": json.loads(item["payload"]),
                **{k:item[k] for k in ("signal","contribution","confidence","explanation")}} for item in evidence]}

    def set_status(self, incident_id, status, operator):
        with self.core.db.write() as c:
            require_capability(c, operator, "triage")
            row = c.execute("SELECT * FROM incidents WHERE incident_id=?", (incident_id,)).fetchone()
            if not row:
                raise SocError("INCIDENT_NOT_FOUND", 404)
            c.execute("UPDATE incidents SET status=?,updated_at=? WHERE incident_id=?", (status, now(), incident_id))
            self.core.events.append(c, event_type="incident.status_changed", source="response", actor_type="operator",
                actor_id=operator.operator_id, agent_id=row["agent_id"], session_id=row["session_id"], task_id=row["task_id"],
                details={"incident_id":incident_id, "status":status})
        return {"incident_id":incident_id, "status":status}
