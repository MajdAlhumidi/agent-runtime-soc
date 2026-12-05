"""Transaction-bound containment and attributed operator release."""
import json
from pydantic import TypeAdapter, ValidationError

from .circuit_breakers import session_scope
from .schemas import Justification
from .guardrails import inspect_for_core
from .errors import SocError
from .identity import require_capability
from .governance import manifest_from_row
from .security import new_id, now
from .storage.statements import Statement


_JUSTIFICATION = TypeAdapter(Justification)


def _operator_justification(core, value):
    try:
        justification = _JUSTIFICATION.validate_python(value)
    except ValidationError:
        raise SocError("CIRCUIT_JUSTIFICATION_REQUIRED", 422) from None
    if inspect_for_core(core, justification):
        raise SocError("SENSITIVE_METADATA_BLOCKED", 422)
    return justification


def policy_view(c, agent_id, policy_version):
    stored = c.run(Statement.RESPONSE_POLICY, (agent_id,)).fetchone()
    if not stored:
        return {"agent_id": agent_id, "version": 0, "policy_version": policy_version,
                "mode": "manual_review", "effective_mode": "manual_review", "status": "default_manual",
                "approved_by": None, "updated_at": None}
    data = dict(stored)
    current = data["policy_version"] == policy_version
    return {**data, "effective_mode": data["mode"] if current else "manual_review",
            "status": "current" if current else "needs_reauthorization"}


def set_response_policy(core, operator, agent_id, data):
    with core.db.write_store() as c:
        require_capability(c, operator, "manage")
        agent = c.run(Statement.AGENT_POLICY_STATUS, (agent_id,)).fetchone()
        if not agent or agent["status"] != "active":
            raise SocError("AGENT_NOT_FOUND", 404)
        if agent["policy_version"] != data.expected_policy_version:
            raise SocError("POLICY_BASE_CHANGED", 409)
        if data.mode == "freeze_on_budget_exhaustion":
            manifest = c.run(Statement.POLICY_BY_VERSION, (agent_id,data.expected_policy_version)).fetchone()
            if manifest is None:
                raise SocError("INVALID_POLICY", 409)
            manifest_from_row(manifest)
        current = policy_view(c, agent_id, agent["policy_version"])
        if current["version"] != data.expected_response_version:
            raise SocError("RESPONSE_POLICY_CHANGED", 409)
        version = current["version"] + 1
        c.run(Statement.UPSERT_RESPONSE_POLICY,
                  (agent_id, version, data.expected_policy_version, data.mode, operator.operator_id, now()))
        core.events.append(c, event_type="response.policy_updated", source="response", actor_type="operator",
                           actor_id=operator.operator_id, agent_id=agent_id, policy_version=data.expected_policy_version,
                           details={"mode":data.mode, "response_version":version})
        return policy_view(c, agent_id, agent["policy_version"])


def apply_budget_containment(core, c, decision_row, triggering_event_id):
    """Called inside the exact denial transaction, never from user input/events API."""
    if decision_row["decision"] != "DENY" or decision_row["reason_code"] != "BUDGET_EXHAUSTED":
        return
    rule = policy_view(c, decision_row["agent_id"], decision_row["policy_version"])
    if rule["effective_mode"] != "freeze_on_budget_exhaustion":
        return
    if c.run(Statement.RESPONSE_EXISTS, (decision_row["decision_id"],)).fetchone():
        return
    changed = c.run(Statement.FREEZE_ACTIVE_SESSION,
                        (decision_row["session_id"], decision_row["agent_id"], decision_row["task_id"], now())).rowcount
    if changed != 1:
        return
    response_id, executed = new_id(), now()
    event_id = core.events.append(c, event_type="response.executed", source="response", actor_type="service",
        agent_id=decision_row["agent_id"], session_id=decision_row["session_id"], task_id=decision_row["task_id"],
        request_id=decision_row["request_id"], decision_id=decision_row["decision_id"], policy_version=decision_row["policy_version"],
        reason_code="BUDGET_LIMIT_CONTAINMENT", details={"response_id":response_id, "triggering_event_id":triggering_event_id,
            "action":"freeze_session", "response_version":rule["version"], "approved_by":rule["approved_by"], "status":"SUCCEEDED"})
    c.run(Statement.INSERT_RESPONSE_ACTION,
              (response_id, triggering_event_id, decision_row["agent_id"], decision_row["session_id"],
               decision_row["decision_id"], decision_row["policy_version"], rule["version"], "freeze_session", executed, event_id))

def apply_circuit_containment(core, repository, decision, session, window, trip, decision_event_id):
    """Persist the trigger and scope transition in the caller's decision transaction."""
    rule = trip.rule
    captured = window.captured
    breaker_id = new_id()
    cooldown = captured + rule.cooldown_seconds if rule.action == "throttle" else None
    if rule.scope == "session" and rule.action == "freeze":
        changed = repository.run(Statement.FREEZE_ACTIVE_SESSION, (
            session["session_id"], decision["agent_id"], session["task_id"], captured,
        )).rowcount
        if changed != 1:
            raise SocError("CIRCUIT_SESSION_CHANGED", 409)
    trigger = core.events.append(repository, event_type="circuit_breaker.triggered", source="circuit_breakers",
        actor_type="service", agent_id=decision["agent_id"], session_id=session["session_id"],
        task_id=session["task_id"], request_id=decision["request_id"], decision_id=decision["decision_id"],
        policy_version=decision["policy_version"], reason_code=trip.reason,
        details={"breaker_id": breaker_id, "decision_event_id": decision_event_id, "cooldown_until": cooldown,
                 **trip.evidence()})
    repository.run(Statement.BREAKER_INSERT_STATE, (
        breaker_id, decision["agent_id"], session["session_id"], rule.scope,
        None if rule.scope == "agent" else session_scope(session),
        decision["name"] if rule.scope == "tool" else None, rule.action, cooldown,
        decision["policy_version"], rule.id, decision["decision_id"], trigger, captured,
    ))


def _transition_session(core, repository, row, state, operator, justification):
    reason = "SESSION_UNFROZEN" if row["status"] == "frozen" else "SESSION_FROZEN"
    repository.run(Statement.SET_SESSION_STATUS, (state, row["session_id"]))
    details = {"previous_state": row["status"], "state": state}
    if justification is not None:
        details["justification"] = justification
    core.events.append(repository, event_type="session.state_changed", source="response", actor_type="operator",
        actor_id=operator.operator_id, agent_id=row["agent_id"], session_id=row["session_id"], task_id=row["task_id"],
        reason_code=reason, details=details)


def _release_breaker(core, repository, row, operator, justification, captured):
    require_capability(repository, operator, "respond")
    justification = _operator_justification(core, justification)
    if row["released_at"] is not None or (row["cooldown_until"] is not None and row["cooldown_until"] <= captured):
        raise SocError("CIRCUIT_BREAKER_INACTIVE", 409)
    status = None
    if row["scope"] == "session" and row["action"] == "freeze":
        session = repository.run(Statement.SESSION_BY_ID, (row["session_id"],)).fetchone()
        if session is None or session["status"] != "frozen":
            raise SocError("CIRCUIT_SESSION_CHANGED", 409)
        available = core._inventory_identity(repository, session["agent_id"]) is None
        status = "active" if available and session["expires_at"] > captured else "closed"
        _transition_session(core, repository, session, status, operator, justification)
    repository.run(Statement.BREAKER_RELEASE, (captured, row["breaker_id"]))
    core.events.append(repository, event_type="circuit_breaker.released", source="response", actor_type="operator",
        actor_id=operator.operator_id, agent_id=row["agent_id"], session_id=row["session_id"],
        decision_id=row["decision_id"], policy_version=row["policy_version"], reason_code="CIRCUIT_BREAKER_RELEASED",
        details={"breaker_id": row["breaker_id"], "trigger_event_id": row["trigger_event_id"],
                 "scope": row["scope"], "justification": justification})
    return status


def release_circuit_breaker(core, operator, breaker_id, justification):
    with core.db.write_store() as repository:
        require_capability(repository, operator, "respond")
        row = repository.run(Statement.BREAKER_STATE, (breaker_id,)).fetchone() if core.db.circuit_breakers else None
        if row is None:
            raise SocError("CIRCUIT_BREAKER_NOT_FOUND", 404)
        _release_breaker(core, repository, row, operator, justification, now())
    return {"breaker_id": breaker_id, "released": True}


def list_circuit_breakers(core, operator):
    with core.db.read_store() as repository:
        require_capability(repository, operator, "read")
        captured = now()
        rows = repository.run(Statement.BREAKER_ACTIVE_STATES, (captured,)).fetchall() if core.db.circuit_breakers else ()
        items = []
        for row in rows:
            item = dict(row)
            evidence = core.events.event_copy(json.loads(item.pop("evidence")))
            items.append({**item, "evidence": evidence["details"]})
        return {"server_time": captured, "items": items}


def set_session_state(core, session_id, state, operator, justification=None):
    with core.db.write_store() as repository:
        require_capability(repository, operator, "respond")
        row = repository.run(Statement.SESSION_BY_ID, (session_id,)).fetchone()
        if row is None:
            raise SocError("SESSION_NOT_FOUND", 404)
        if row["status"] == "closed":
            raise SocError("SESSION_CLOSED", 409)
        captured = now()
        unfreezing = state == "active" and row["status"] == "frozen"
        if unfreezing and core.db.circuit_breakers:
            binding = repository.run(Statement.BREAKER_SESSION_FREEZE, (row["agent_id"], session_id)).fetchone()
            if binding is not None:
                breaker = repository.run(Statement.BREAKER_STATE, (binding["breaker_id"],)).fetchone()
                status = _release_breaker(core, repository, breaker, operator, justification, captured)
                return {"session_id": session_id, "status": status}
        if row["expires_at"] <= captured:
            if not (unfreezing and row["conversation_digest"] is not None):
                raise SocError("SESSION_CLOSED", 409)
            # Clear the conversation freeze without reactivating an expired lease.
            state = "closed"
        elif unfreezing and core._inventory_identity(repository, row["agent_id"]) is not None:
            state = "closed"
        if row["status"] != state:
            if justification is not None:
                justification = _operator_justification(core, justification)
            _transition_session(core, repository, row, state, operator, justification if unfreezing else None)
    return {"session_id": session_id, "status": state}
