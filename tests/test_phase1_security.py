import sqlite3
from concurrent.futures import ThreadPoolExecutor
from app.schemas import ActionRequest
from .conftest import action, policy, register


def test_three_decisions_and_server_context(environment):
    client, admin, core = environment
    agent, auth = register(client, admin, budget=10)
    sid = agent["session_id"]
    allowed = client.post("/v1/decisions", headers=auth, json=action(sid, "lookup-1")).json()
    assert allowed["decision"] == "ALLOW" and allowed["budget_remaining"] == 9
    denied = client.post("/v1/decisions", headers=auth, json=action(sid, "lookup-2", sku="SKU-200")).json()
    assert denied["decision"] == "DENY" and denied["reason_code"] == "ACTION_NOT_PERMITTED"
    pending = client.post("/v1/decisions", headers=auth, json=action(sid, "discount-1", "discount_apply", percentage=8)).json()
    assert pending["decision"] == "REQUIRE_APPROVAL" and pending["cost_units"] == 0
    context = client.get(f"/v1/context/{sid}", headers=auth).json()
    assert context["agent_id"] == agent["agent_id"] and context["budget_used"] == 1
    with core.db.read() as c:
        assert c.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert c.execute("SELECT secret_digest FROM soc_read_credentials").fetchone()[0] != agent["agent_token"]


def test_idempotent_reservation_and_approval_pending(environment):
    client, admin, _ = environment
    agent, auth = register(client, admin, budget=10)
    sid = agent["session_id"]
    request = action(sid, "lookup-repeat")
    a = client.post("/v1/decisions", headers=auth, json=request).json()
    b = client.post("/v1/decisions", headers=auth, json=request).json()
    assert a["decision_id"] == b["decision_id"] and b["replayed"] and b["budget_remaining"] == 9
    pending = client.post("/v1/decisions", headers=auth, json=action(sid, "review", "discount_apply", percentage=5)).json()
    approval = client.post(f"/admin/decisions/{pending['decision_id']}/approve", headers=admin,
                           json={"action_fingerprint": pending["action_fingerprint"]})
    assert approval.status_code == 200
    still_pending = client.post("/v1/decisions", headers=auth, json=action(sid, "review", "discount_apply", percentage=5)).json()
    assert still_pending["decision"] == "REQUIRE_APPROVAL"
    assert client.get(f"/v1/context/{sid}", headers=auth).json()["budget_used"] == 1


def test_session_isolation_and_freeze(environment):
    client, admin, _ = environment
    a, auth_a = register(client, admin, name="A")
    b, auth_b = register(client, admin, name="B")
    assert client.get(f"/v1/context/{b['session_id']}", headers=auth_a).status_code == 403
    assert client.post(f"/admin/sessions/{a['session_id']}/state", headers=admin, json={"state": "frozen"}).status_code == 200
    assert client.post("/v1/decisions", headers=auth_a, json=action(a["session_id"], "frozen")).json()["decision"] == "DENY"
    assert client.post("/v1/decisions", headers=auth_b, json=action(b["session_id"], "active")).json()["decision"] == "ALLOW"


def test_revocation_and_separate_operator_auth(environment):
    client, admin, _ = environment
    a, auth = register(client, admin)
    assert client.get("/admin/agents", headers=auth).status_code == 401
    assert client.post(f"/admin/credentials/{a['key_id']}/revoke", headers=admin).status_code == 200
    assert client.get(f"/v1/context/{a['session_id']}", headers=auth).status_code == 401
    events = client.get("/admin/events", headers=admin).json()
    failures = [e for e in events if e["event_type"] == "auth.rejected"]
    assert failures and all(e["agent_id"] is None and e["actor_type"] == "unauthenticated" for e in failures)
    assert a["agent_token"] not in str(events)


def test_concurrent_budget_reservations(environment):
    client, admin, core = environment
    a, auth = register(client, admin, budget=5, agent_policy=policy(cost=1))
    principal = core.authenticate_agent(auth["Authorization"])
    def reserve(i):
        req = ActionRequest.model_validate(action(a["session_id"], f"parallel-{i}"))
        return core.authorize(principal, req).decision.decision
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(reserve, range(12)))
    assert results.count("ALLOW") == 5 and results.count("DENY") == 7
    assert client.get(f"/v1/context/{a['session_id']}", headers=auth).json()["budget_used"] == 5


def test_audit_failure_rolls_back_reservation(environment, monkeypatch):
    client, admin, core = environment
    a, auth = register(client, admin, budget=10)
    append = core.events.append
    def unavailable(c, **fields):
        if fields["event_type"] == "policy.decision":
            raise sqlite3.OperationalError("synthetic audit failure")
        return append(c, **fields)
    monkeypatch.setattr(core.events, "append", unavailable)
    r = client.post("/v1/decisions", headers=auth, json=action(a["session_id"], "rollback"))
    assert r.status_code == 503 and r.json()["error"]["decision"] == "DENY"
    with core.db.read() as c:
        assert c.execute("SELECT budget_used FROM sessions WHERE session_id=?", (a["session_id"],)).fetchone()[0] == 0
        assert c.execute("SELECT COUNT(*) FROM decisions").fetchone()[0] == 0


def test_validation_rejects_noncontract_input(environment):
    client, admin, _ = environment
    a, auth = register(client, admin)
    invalid = action(a["session_id"], "invalid-schema")
    invalid["schema_version"] = 2
    r = client.post("/v1/decisions", headers=auth, json=invalid)
    assert r.status_code == 422 and r.json()["error"]["decision"] == "DENY"
    assert client.get(f"/v1/context/{a['session_id']}", headers=auth).json()["budget_used"] == 0


def test_policy_integrity_is_required_before_allow(environment):
    client, admin, core = environment
    a, auth = register(client, admin)
    # A controlled corrupt-store fixture verifies fail-closed behavior, without any deployed system.
    with core.db.write() as c:
        c.execute("DROP TRIGGER policy_version_no_update")  # Simulate out-of-band corruption.
        c.execute("UPDATE policies SET digest=? WHERE agent_id=?", ("0" * 64, a["agent_id"]))
    outcome = client.post("/v1/decisions",headers=auth,json=action(a["session_id"],"integrity-check")).json()
    assert outcome["decision"] == "DENY" and outcome["reason_code"] == "INVALID_POLICY"
    assert client.get("/v1/tools",headers=auth,params={"session_id":a["session_id"]}).json()==[]
