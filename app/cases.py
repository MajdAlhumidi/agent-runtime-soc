"""Decision-to-outcome investigation views over trusted, redacted records."""
import json
from .core import SocError


def decision_view(row):
    fields = ("decision_id","agent_id","session_id","task_id","request_id","kind","name","target", "policy_version",
              "decision","reason_code","state","cost_units","approval_id","created_at","updated_at","claimed_at")
    return {**{key:row[key] for key in fields}, "action_fingerprint":row["fingerprint"], "arguments":json.loads(row["review_json"])}


def list_decisions(core, limit=200):
    with core.db.read() as c:
        rows = c.execute("SELECT d.*,a.name AS agent_name,o.status AS outcome_status FROM decisions d JOIN agents a USING(agent_id) LEFT JOIN outcomes o USING(decision_id) ORDER BY d.updated_at DESC LIMIT ?", (limit,)).fetchall()
        return [{**decision_view(row), "agent_name":row["agent_name"], "outcome_status":row["outcome_status"]} for row in rows]


def timeline(core, decision_id):
    with core.db.read() as c:
        decision = c.execute("SELECT * FROM decisions WHERE decision_id=?", (decision_id,)).fetchone()
        if not decision:
            raise SocError("DECISION_NOT_FOUND", 404)
        approvals = c.execute("SELECT approval_id,decision_id,policy_version,approved_by,created_at,expires_at,consumed_at FROM approvals WHERE decision_id=? ORDER BY created_at", (decision_id,)).fetchall()
        event_rows = c.execute("SELECT seq,payload FROM events WHERE decision_id=? ORDER BY seq", (decision_id,)).fetchall()
        outcome = c.execute("SELECT payload FROM outcomes WHERE decision_id=?", (decision_id,)).fetchone()
        executions = c.execute("SELECT COUNT(*) FROM mock_tool_runs WHERE decision_id=?", (decision_id,)).fetchone()[0]
        return {"decision":decision_view(decision), "approvals":[dict(row) for row in approvals],
                "events":[{"seq": row["seq"], **json.loads(row["payload"])} for row in event_rows],
                "outcome":json.loads(outcome["payload"]) if outcome else None,
                "confirmed_mock_executions":executions if decision["kind"] == "tool" else None}
