import sqlite3
import httpx
from concurrent.futures import ThreadPoolExecutor
from app.actions import tool_definition
from app.schemas import ToolCall
from .conftest import action, policy, register


def call(client, token, sid, key, name="catalog_lookup", **args):
    return client.post("/v1/tools/call", headers=token, json={"session_id":sid, "request_id":key,
                       "name":name, "arguments":args or {"sku":"SKU-100"}})


def test_discount_exact_approval_and_one_execution(environment):
    client, admin, core = environment
    a, token = register(client, admin, budget=10)
    sid = a["session_id"]
    pending = call(client, token, sid, "discount", "discount_apply", sku="SKU-100", percentage=10).json()
    dec = pending["decision"]
    assert dec["decision"] == "REQUIRE_APPROVAL" and pending["outcome"] is None
    with core.db.read() as c:
        assert c.execute("SELECT COUNT(*) FROM mock_tool_runs").fetchone()[0] == 0
    approval = client.post(f"/admin/decisions/{dec['decision_id']}/approve", headers=admin,
                           json={"action_fingerprint":dec["action_fingerprint"]}).json()
    executed = call(client, token, sid, "discount", "discount_apply", sku="SKU-100", percentage=10).json()
    assert executed["outcome"]["status"] == "SUCCEEDED" and executed["result"]["discount_percentage"] == 10
    assert executed["decision"]["approval_id"] == approval["approval_id"]
    replay = call(client, token, sid, "discount", "discount_apply", sku="SKU-100", percentage=10).json()
    assert replay["decision"]["replayed"] and replay["outcome"] == executed["outcome"]
    with core.db.read() as c:
        assert c.execute("SELECT COUNT(*) FROM mock_tool_runs WHERE name='discount_apply'").fetchone()[0] == 1
        assert c.execute("SELECT COUNT(*) FROM approvals WHERE consumed_at IS NOT NULL").fetchone()[0] == 1
        assert c.execute("SELECT budget_used FROM sessions WHERE session_id=?", (sid,)).fetchone()[0] == 3
    events = client.get("/admin/events", headers=admin).json()
    linked = [e for e in events if e["decision_id"] == dec["decision_id"]]
    assert {"policy.decision", "approval.granted", "approval.consumed", "tool.outcome"} <= {e["event_type"] for e in linked}
    assert len([e for e in linked if e["event_type"] == "tool.outcome"]) == 1


def test_expired_approval_requires_fresh_review(environment):
    client, admin, core = environment
    a, auth = register(client, admin)
    sid = a["session_id"]
    args = {"sku":"SKU-100", "percentage":5}
    d = call(client, auth, sid, "expired-review", "discount_apply", **args).json()["decision"]
    client.post(f"/admin/decisions/{d['decision_id']}/approve", headers=admin,
                json={"action_fingerprint":d["action_fingerprint"]}).raise_for_status()
    # Advance the fixture's recorded expiry, without changing any real deployment.
    with core.db.write() as c:
        c.execute("UPDATE approvals SET expires_at=0 WHERE decision_id=?", (d["decision_id"],))
    still = call(client, auth, sid, "expired-review", "discount_apply", **args).json()
    assert still["decision"]["decision"] == "REQUIRE_APPROVAL" and still["outcome"] is None
    with core.db.read() as c:
        assert c.execute("SELECT COUNT(*) FROM mock_tool_runs").fetchone()[0] == 0


def test_operator_rejection_stops_pending_action(environment):
    client, admin, core = environment
    a, auth = register(client, admin)
    args = {"sku":"SKU-100","percentage":5}
    pending = call(client,auth,a["session_id"],"rejected","discount_apply",**args).json()["decision"]
    client.post(f"/admin/decisions/{pending['decision_id']}/reject",headers=admin,
                json={"action_fingerprint":pending["action_fingerprint"]}).raise_for_status()
    result = call(client,auth,a["session_id"],"rejected","discount_apply",**args).json()
    assert result["decision"]["decision"] == "DENY" and result["outcome"] is None
    with core.db.read() as c:
        assert c.execute("SELECT COUNT(*) FROM mock_tool_runs").fetchone()[0] == 0


def test_approval_is_bound_to_the_normalized_action(environment):
    client, admin, core = environment
    a, auth = register(client, admin)
    sid = a["session_id"]
    original = {"sku":"SKU-100","percentage":5}
    p = call(client,auth,sid,"bound-review","discount_apply",**original).json()["decision"]
    client.post(f"/admin/decisions/{p['decision_id']}/approve",headers=admin,
                json={"action_fingerprint":p["action_fingerprint"]}).raise_for_status()
    different = call(client,auth,sid,"bound-review","discount_apply",sku="SKU-100",percentage=6).json()
    assert different["decision"]["decision"] == "DENY" and different["outcome"] is None
    with core.db.read() as c:
        assert c.execute("SELECT COUNT(*) FROM mock_tool_runs").fetchone()[0] == 0
    assert call(client,auth,sid,"bound-review","discount_apply",**original).json()["outcome"]["status"] == "SUCCEEDED"


def test_concurrent_retries_claim_one_approved_operation(environment):
    client, admin, core = environment
    a, auth = register(client, admin, budget=10)
    args = {"sku":"SKU-100","percentage":5}
    sid = a["session_id"]
    pending = call(client,auth,sid,"parallel-review","discount_apply",**args).json()["decision"]
    client.post(f"/admin/decisions/{pending['decision_id']}/approve",headers=admin,
                json={"action_fingerprint":pending["action_fingerprint"]}).raise_for_status()
    principal=core.authenticate_agent(auth["Authorization"])
    request=ToolCall(session_id=sid,request_id="parallel-review",name="discount_apply",arguments=args)
    with ThreadPoolExecutor(max_workers=6) as pool:
        results=list(pool.map(lambda _:client.app.state.tool_gateway.call(principal,request),range(8)))
    assert any(r["outcome"] and r["outcome"]["status"]=="SUCCEEDED" for r in results)
    with core.db.read() as c:
        assert c.execute("SELECT COUNT(*) FROM mock_tool_runs").fetchone()[0]==1
        assert c.execute("SELECT COUNT(*) FROM approvals WHERE consumed_at IS NOT NULL").fetchone()[0]==1
        assert c.execute("SELECT budget_used FROM sessions WHERE session_id=?",(sid,)).fetchone()[0]==3


def test_policy_revision_requires_new_decision(environment):
    client, admin, _ = environment
    a, auth = register(client, admin)
    sid = a["session_id"]
    args = {"sku":"SKU-100", "percentage":5}
    d = call(client, auth, sid, "policy-version", "discount_apply", **args).json()["decision"]
    client.post(f"/admin/decisions/{d['decision_id']}/approve", headers=admin,
                json={"action_fingerprint":d["action_fingerprint"]}).raise_for_status()
    client.put(f"/admin/agents/{a['agent_id']}/policy", headers=admin, json=policy()).raise_for_status()
    response = call(client, auth, sid, "policy-version", "discount_apply", **args).json()
    assert response["decision"]["decision"] == "DENY" and response["decision"]["reason_code"] == "POLICY_CHANGED"


def test_reserved_decision_is_claimed_once(environment):
    client, admin, _ = environment
    a, auth = register(client, admin, budget=10)
    sid = a["session_id"]
    reserved = client.post("/v1/decisions", headers=auth, json=action(sid,"shared-op")).json()
    result = call(client, auth, sid, "shared-op").json()
    assert result["decision"]["decision_id"] == reserved["decision_id"]
    assert result["decision"]["budget_remaining"] == 9 and result["outcome"]["status"] == "SUCCEEDED"


def test_confirmed_failure_and_uncertain_outcome(environment, monkeypatch):
    client, admin, core = environment
    a, auth = register(client, admin, agent_policy=policy(lookup_targets=["SKU-100", "SKU-999"]))
    absent = call(client, auth, a["session_id"], "missing-item", sku="SKU-999").json()
    assert absent["outcome"]["status"] == "FAILED"
    def timed_out(*args):
        raise TimeoutError("synthetic timeout")
    monkeypatch.setattr(client.app.state.tool_gateway, "_perform", timed_out)
    timed = call(client, auth, a["session_id"], "timeout").json()
    assert timed["outcome"]["status"] == "UNKNOWN"
    replay = call(client, auth, a["session_id"], "timeout").json()
    assert replay["decision"]["replayed"] and replay["outcome"]["status"] == "UNKNOWN"
    with core.db.read() as c:
        assert c.execute("SELECT COUNT(*) FROM mock_tool_runs").fetchone()[0] == 0


def test_local_effect_rolls_back_when_outcome_audit_fails(environment, monkeypatch):
    client, admin, core = environment
    a, auth = register(client, admin)
    append = core.events.append
    def audit(c, **fields):
        if fields["event_type"] == "tool.outcome":
            raise sqlite3.OperationalError("synthetic outcome store failure")
        return append(c, **fields)
    monkeypatch.setattr(core.events, "append", audit)
    r = call(client, auth, a["session_id"], "outcome-failure")
    assert r.status_code == 503
    with core.db.read() as c:
        assert c.execute("SELECT COUNT(*) FROM mock_tool_runs").fetchone()[0] == 0
        assert c.execute("SELECT state FROM soc_read_decisions WHERE request_id='outcome-failure'").fetchone()[0] == "claimed"
    retry = call(client, auth, a["session_id"], "outcome-failure").json()
    assert retry["decision"]["replayed"] and retry["outcome"] is None


def chat_body():
    spec = tool_definition("catalog_lookup")
    return {"model":"soc-fixture-sales", "messages":[{"role":"user","content":"lookup SKU-100"}], "max_tokens":100,
            "tools":[{"type":"function", "function":{"name":spec["name"],"description":spec["description"],"parameters":spec["schema"]}}]}


def test_llm_fixture_usage_and_no_reexecution(environment):
    client, admin, _ = environment
    a, auth = register(client, admin)
    headers = {**auth, "X-SOC-Session":a["session_id"], "X-SOC-Request-ID":"model-call"}
    reply = client.post("/v1/chat/completions", headers=headers, json=chat_body())
    assert reply.status_code == 200 and reply.json()["choices"][0]["message"]["tool_calls"]
    assert client.post("/v1/chat/completions", headers=headers, json=chat_body()).status_code == 409
    events = client.get("/admin/events", headers=admin).json()
    measured = [e for e in events if e["event_type"] == "llm.outcome"]
    assert len(measured) == 1 and measured[0]["details"]["usage_source"] == "estimated"
    assert "lookup SKU-100" not in str(events)


def test_llm_timeout_recorded_as_unknown(environment, monkeypatch):
    client, admin, _ = environment
    a, auth = register(client, admin)
    def timeout(_):
        raise httpx.ReadTimeout("synthetic provider timeout")
    monkeypatch.setattr("app.gateways.llm.fixture_completion", timeout)
    r = client.post("/v1/chat/completions", headers={**auth, "X-SOC-Session":a["session_id"], "X-SOC-Request-ID":"llm-timeout"}, json=chat_body())
    assert r.status_code == 504
    event = next(e for e in client.get("/admin/events", headers=admin).json() if e["event_type"] == "llm.outcome")
    assert event["details"]["status"] == "UNKNOWN"
