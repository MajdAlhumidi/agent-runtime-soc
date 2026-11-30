"""One explicitly authorized, internal containment playbook.

Only a trusted core-generated budget denial can trigger it. No model, risk
score, external command, network action, or agent-reported signal can do so.
"""
from .errors import SocError
from .identity import require_capability
from .governance import manifest_from_row
from .security import new_id, now


def policy_view(c, agent_id, policy_version):
    stored = c.execute("SELECT * FROM response_policies WHERE agent_id=?", (agent_id,)).fetchone()
    if not stored:
        return {"agent_id": agent_id, "version": 0, "policy_version": policy_version,
                "mode": "manual_review", "effective_mode": "manual_review", "status": "default_manual",
                "approved_by": None, "updated_at": None}
    data = dict(stored)
    current = data["policy_version"] == policy_version
    return {**data, "effective_mode": data["mode"] if current else "manual_review",
            "status": "current" if current else "needs_reauthorization"}


def set_response_policy(core, operator, agent_id, data):
    with core.db.write() as c:
        require_capability(c, operator, "manage")
        agent = c.execute("SELECT policy_version,status FROM agents WHERE agent_id=?", (agent_id,)).fetchone()
        if not agent or agent["status"] != "active":
            raise SocError("AGENT_NOT_FOUND", 404)
        if agent["policy_version"] != data.expected_policy_version:
            raise SocError("POLICY_BASE_CHANGED", 409)
        if data.mode == "freeze_on_budget_exhaustion":
            manifest = c.execute("SELECT * FROM policies WHERE agent_id=? AND version=?", (agent_id,data.expected_policy_version)).fetchone()
            if manifest is None:
                raise SocError("INVALID_POLICY", 409)
            manifest_from_row(manifest)
        current = policy_view(c, agent_id, agent["policy_version"])
        if current["version"] != data.expected_response_version:
            raise SocError("RESPONSE_POLICY_CHANGED", 409)
        version = current["version"] + 1
        c.execute("""INSERT INTO response_policies VALUES(?,?,?,?,?,?) ON CONFLICT(agent_id) DO UPDATE SET
                     version=excluded.version,policy_version=excluded.policy_version,mode=excluded.mode,
                     approved_by=excluded.approved_by,updated_at=excluded.updated_at""",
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
    if c.execute("SELECT 1 FROM response_actions WHERE decision_id=?", (decision_row["decision_id"],)).fetchone():
        return
    changed = c.execute("""UPDATE sessions SET status='frozen' WHERE session_id=? AND agent_id=?
                           AND task_id=? AND status='active' AND expires_at>?""",
                        (decision_row["session_id"], decision_row["agent_id"], decision_row["task_id"], now())).rowcount
    if changed != 1:
        return
    response_id, executed = new_id(), now()
    event_id = core.events.append(c, event_type="response.executed", source="response", actor_type="service",
        agent_id=decision_row["agent_id"], session_id=decision_row["session_id"], task_id=decision_row["task_id"],
        request_id=decision_row["request_id"], decision_id=decision_row["decision_id"], policy_version=decision_row["policy_version"],
        reason_code="BUDGET_LIMIT_CONTAINMENT", details={"response_id":response_id, "triggering_event_id":triggering_event_id,
            "action":"freeze_session", "response_version":rule["version"], "approved_by":rule["approved_by"], "status":"SUCCEEDED"})
    c.execute("INSERT INTO response_actions VALUES(?,?,?,?,?,?,?,?,?,?)",
              (response_id, triggering_event_id, decision_row["agent_id"], decision_row["session_id"],
               decision_row["decision_id"], decision_row["policy_version"], rule["version"], "freeze_session", executed, event_id))
