"""Decision-to-outcome investigation views over trusted, redacted records."""
import json
from .core import SocError
from .storage.statements import Statement


def decision_view(row):
    fields = ("decision_id","agent_id","session_id","task_id","request_id","kind","name","target", "policy_version",
              "decision","reason_code","state","cost_units","approval_id","created_at","updated_at","claimed_at")
    return {**{key:row[key] for key in fields}, "action_fingerprint":row["fingerprint"], "arguments":json.loads(row["review_json"])}


def list_decisions(core, limit=200):
    with core.db.read_store() as c:
        rows = c.run(Statement.RECENT_DECISIONS, (limit,)).fetchall()
        return [{**decision_view(row), "agent_name":row["agent_name"], "outcome_status":row["outcome_status"]} for row in rows]


def timeline(core, decision_id):
    with core.db.read_store() as c:
        decision = c.run(Statement.DECISION_BY_ID, (decision_id,)).fetchone()
        if not decision:
            raise SocError("DECISION_NOT_FOUND", 404)
        approvals = c.run(Statement.DECISION_APPROVALS, (decision_id,)).fetchall()
        event_rows = c.run(Statement.DECISION_EVENTS, (decision_id,)).fetchall()
        outcome = c.run(Statement.DECISION_OUTCOME_PAYLOAD, (decision_id,)).fetchone()
        executions = c.run(Statement.DECISION_TOOL_RUN_COUNT, (decision_id,)).fetchone()[0]
        return {"decision":decision_view(decision), "approvals":[dict(row) for row in approvals],
                "events":[{"seq": row["seq"], **json.loads(row["payload"])} for row in event_rows],
                "outcome":json.loads(outcome["payload"]) if outcome else None,
                "confirmed_mock_executions":executions if decision["kind"] == "tool" else None}
