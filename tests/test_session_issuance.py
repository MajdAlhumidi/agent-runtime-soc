from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import sqlite3
from threading import Event

from fastapi.testclient import TestClient

from app.audit import initialize_journal
from app.config import Settings
from app.db import SCHEMA
from app.events import EventCollector
from app.gateways import llm
from app.main import create_app
from app.security import issue_key
from .conftest import action, register


def issuer(client, admin, agent_id):
    issued = client.post("/admin/operators", headers=admin, json={
        "role": "session_issuer", "label": "webhook-session-service", "allowed_agent_ids": [agent_id],
    })
    assert issued.status_code == 201
    data = issued.json()
    return data["operator_id"], {"Authorization": "Bearer " + data["operator_token"]}


def conversation(agent_id, external_id="uchat:conversation-811", **changes):
    return {"agent_id": agent_id, "approved_task": "sales", "budget_limit": 50000,
            "external_conversation_id": external_id, "reuse_active": True, **changes}


def test_session_issuer_can_only_issue_and_read_allowed_sessions(environment):
    client, admin, core = environment
    allowed, agent_auth = register(client, admin)
    outside, _ = register(client, admin, name="Other agent")
    operator_id, auth = issuer(client, admin, allowed["agent_id"])
    assert client.get("/admin/me", headers=auth).json()["capabilities"] == ["issue_sessions", "read_sessions"]
    args = conversation(allowed["agent_id"])
    response = client.post("/admin/sessions", headers=auth, json=args)
    assert response.status_code == 201
    session_id = response.json()["session_id"]
    # The legacy request shape also works for allowed agents.
    assert client.post("/admin/sessions", headers=auth, json={
        "agent_id": allowed["agent_id"], "approved_task": "sales", "budget_limit": 9,
    }).status_code == 201
    sessions = client.get("/admin/sessions", headers=auth).json()
    assert {s["agent_id"] for s in sessions} == {allowed["agent_id"]}
    response = client.get("/admin/sessions", headers=auth, params={"session_id": session_id})
    assert response.status_code == 200
    metadata, = response.json()
    assert metadata["status"] == "active" and metadata["budget_limit"] == 50000
    assert {"conversation_digest", "external_conversation_id", "risk_score", "confidence"}.isdisjoint(metadata)
    assert client.get("/admin/sessions", headers=auth, params={"session_id": outside["session_id"]}).json() == []
    assert client.get("/admin/sessions", headers=auth, params={"agent_id": outside["agent_id"]}).status_code == 403
    assert client.post("/admin/sessions", headers=auth, json=conversation(outside["agent_id"])).status_code == 403
    assert client.post("/admin/sessions", headers=agent_auth, json=args).status_code == 401
    assert client.get(f"/v1/context/{session_id}", headers=auth).status_code == 401
    assert client.post(f"/admin/operators/{operator_id}/revoke", headers=admin, json={}).status_code == 200
    assert client.post("/admin/sessions", headers=auth, json=args).status_code == 401
    assert client.get("/admin/sessions", headers=auth).status_code == 401
    with core.db.read() as c:
        assert c.execute("SELECT COUNT(*) FROM sessions WHERE conversation_digest IS NOT NULL").fetchone()[0] == 1


def test_session_issuer_is_denied_every_other_admin_route(environment):
    client, admin, _ = environment
    agent, auth_agent = register(client, admin)
    _, auth = issuer(client, admin, agent["agent_id"])
    pending = client.post("/v1/decisions", headers=auth_agent, json=action(
        agent["session_id"], "pending-for-review", "discount_apply", percentage=5,
    )).json()
    allowed = {("GET", "/admin/me"), ("GET", "/admin/sessions"), ("POST", "/admin/sessions")}
    identifiers = {"agent_id": agent["agent_id"], "session_id": agent["session_id"],
                   "decision_id": pending["decision_id"]}
    checked = set()
    for route in client.app.routes:
        if not route.path.startswith("/admin/"):
            continue
        for method in route.methods:
            if (method, route.path) in allowed:
                continue
            path = route.path.format_map({name: identifiers.get(name, "fixture-id") for name in route.param_convertors})
            response = client.request(method, path, headers=auth, params={"once": "true"}, **(
                {"json": {"action_fingerprint": pending["action_fingerprint"]}} if method in ("POST", "PUT") else {}
            ))
            assert response.status_code == 403, (method, route.path, response.status_code)
            assert response.json()["error"]["code"] == "OPERATOR_PERMISSION_REQUIRED"
            checked.add((method, route.path))
    assert {("GET", "/admin/events"), ("POST", "/admin/agents"), ("GET", "/admin/stream"),
            ("POST", "/admin/decisions/{decision_id}/approve"), ("POST", "/admin/sessions/{session_id}/state")} <= checked
    trace = client.get(f"/admin/decisions/{pending['decision_id']}/timeline", headers=admin).json()
    assert trace["approvals"] == [] and trace["decision"]["state"] == "pending"


def test_issuer_key_requires_an_explicit_registered_scope(environment):
    client, admin, _ = environment
    payload = {"role": "session_issuer", "label": "scoped-key"}
    assert client.post("/admin/operators", headers=admin, json=payload).status_code == 422
    assert client.post("/admin/operators", headers=admin, json={**payload, "allowed_agent_ids": []}).status_code == 422
    assert client.post("/admin/operators", headers=admin, json={
        **payload, "allowed_agent_ids": ["unknown-agent"],
    }).status_code == 404


def test_concurrent_get_or_create_reuses_the_lease_and_persists_a_freeze(environment):
    client, admin, core = environment
    a, _ = register(client, admin)
    b, _ = register(client, admin)
    _, auth = issuer(client, admin, a["agent_id"])
    args = conversation(a["agent_id"])
    with ThreadPoolExecutor(max_workers=8) as workers:
        results = list(workers.map(lambda _: client.post("/admin/sessions", headers=auth, json=args), range(12)))
    assert sorted(r.status_code for r in results) == [200] * 11 + [201]
    session_ids = {r.json()["session_id"] for r in results}
    session_id, = session_ids
    state_path = f"/admin/sessions/{session_id}/state"
    changed_budget = client.post("/admin/sessions", headers=auth, json={**args, "budget_limit": 99}).json()
    assert changed_budget["budget_limit"] == 50000 and changed_budget["session_id"] == session_id
    task_change = client.post("/admin/sessions", headers=auth, json={**args, "approved_task": "support"})
    assert task_change.status_code == 409 and task_change.json()["error"]["code"] == "SESSION_TASK_MISMATCH"
    other = client.post("/admin/sessions", headers=admin, json=conversation(b["agent_id"]))
    assert other.status_code == 201 and other.json()["session_id"] != session_id
    assert client.post(state_path, headers=admin, json={"state": "frozen"}).status_code == 200

    for expired in (False, True):
        if expired:
            with core.db.write() as c:
                c.execute("UPDATE sessions SET expires_at=0 WHERE session_id=?", (session_id,))
        for reuse in (True, False):
            denied = client.post("/admin/sessions", headers=auth, json={**args, "reuse_active": reuse})
            assert denied.status_code == 409 and denied.json()["error"]["code"] == "SESSION_FROZEN"
        metadata, = client.get("/admin/sessions", headers=auth, params={"session_id": session_id}).json()
        assert metadata["status"] == "frozen"

    resumed = client.post(state_path, headers=admin, json={"state": "active"})
    assert resumed.status_code == 200 and resumed.json()["status"] == "closed"
    release, = [event for event in client.get("/admin/events", headers=admin).json()
                if event["session_id"] == session_id and event["reason_code"] == "SESSION_UNFROZEN"]
    assert release["details"] == {"previous_state": "frozen", "state": "closed"}
    renewed = client.post("/admin/sessions", headers=auth, json={**args, "budget_limit": 99})
    assert renewed.status_code == 201 and renewed.json()["session_id"] != session_id
    assert renewed.json()["budget_limit"] == 99 and renewed.json()["budget_used"] == 0
    with core.db.read() as c:
        assert c.execute("SELECT COUNT(*) FROM events WHERE event_type='session.created' AND session_id=?",
                         (session_id,)).fetchone()[0] == 1
        assert c.execute("SELECT conversation_digest FROM soc_read_sessions WHERE session_id=?", (session_id,)).fetchone()[0] != args["external_conversation_id"]
    assert args["external_conversation_id"] not in client.get("/admin/events", headers=admin).text


def test_responder_unfreezes_live_conversation_and_preserves_spent_budget(environment):
    client, admin, _ = environment
    agent, agent_auth = register(client, admin)
    _, issuer_auth = issuer(client, admin, agent["agent_id"])
    issued = client.post("/admin/operators", headers=admin, json={"role": "responder", "label": "test-responder"})
    assert issued.status_code == 201
    responder = issued.json()
    responder_auth = {"Authorization": "Bearer " + responder["operator_token"]}
    args = conversation(agent["agent_id"], budget_limit=100)
    session = client.post("/admin/sessions", headers=issuer_auth, json=args).json()
    session_id = session["session_id"]
    call = client.post("/v1/tools/call", headers=agent_auth, json={
        "session_id": session_id, "request_id": "before-freeze", "name": "catalog_lookup",
        "arguments": {"sku": "SKU-100"},
    })
    assert call.json()["outcome"]["status"] == "SUCCEEDED"
    path = f"/admin/sessions/{session_id}/state"
    assert client.post(path, headers=admin, json={"state": "frozen"}).status_code == 200
    assert client.post("/admin/sessions", headers=issuer_auth, json=args).status_code == 409
    for auth, code in ((issuer_auth, 403), (agent_auth, 401)):
        assert client.post(path, headers=auth, json={"state": "active"}).status_code == code
    released = client.post(path, headers=responder_auth, json={"state": "active"})
    assert released.status_code == 200 and released.json()["status"] == "active"
    reused = client.post("/admin/sessions", headers=issuer_auth, json={**args, "budget_limit": 900, "ttl_seconds": 604800})
    assert reused.status_code == 200
    assert reused.json() == {**session, "budget_used": 1, "reused": True}
    release, = [event for event in client.get("/admin/events", headers=admin).json()
                if event["session_id"] == session_id and event["reason_code"] == "SESSION_UNFROZEN"]
    assert release["event_type"] == "session.state_changed"
    assert release["actor_id"] == responder["operator_id"]
    assert release["details"] == {"previous_state": "frozen", "state": "active"}


def test_lease_reuse_preserves_in_flight_charge_and_agent_credential(environment, monkeypatch):
    client, admin, _ = environment
    agent, auth = register(client, admin)
    _, issuer_auth = issuer(client, admin, agent["agent_id"])
    args = conversation(agent["agent_id"], budget_limit=3000)
    session = client.post("/admin/sessions", headers=issuer_auth, json=args).json()
    session_id = session["session_id"]
    key_path = f"/admin/agents/{agent['agent_id']}/credentials"
    keys = client.get(key_path, headers=admin).json()
    started, release = Event(), Event()
    fixture = llm.fixture_completion

    def paused_completion(body):
        started.set()
        assert release.wait(timeout=10)
        return fixture(body)

    monkeypatch.setattr(llm, "fixture_completion", paused_completion)
    headers = {**auth, "X-SOC-Session": session_id, "X-SOC-Request-ID": "stable-inflight-completion"}
    body = {"model": "soc-fixture-sales", "messages": [{"role": "user", "content": "lookup SKU-100"}]}
    with ThreadPoolExecutor(max_workers=1) as worker:
        in_flight = worker.submit(client.post, "/v1/chat/completions", headers=headers, json=body)
        try:
            assert started.wait(timeout=10)
            contexts = client.get(f"/v1/context/{session_id}", headers=auth).json()
            assert contexts["budget_used"] > 0
            reused = client.post("/admin/sessions", headers=issuer_auth, json={**args, "budget_limit": 6000})
            assert reused.status_code == 200
            assert reused.json() == {**session, "budget_used": contexts["budget_used"], "reused": True}
        finally:
            release.set()
        completed = in_flight.result(timeout=10)
    assert completed.status_code == 200
    assert client.get(f"/v1/context/{session_id}", headers=auth).json() == contexts
    assert client.get(key_path, headers=admin).json() == keys
    duplicate = client.post("/v1/chat/completions", headers=headers, json=body)
    assert duplicate.status_code == 409 and duplicate.json()["error"]["code"] == "REQUEST_ALREADY_CLAIMED"


def test_stable_request_ids_charge_and_dispatch_once_even_across_conversation_rotation(environment):
    client, admin, core = environment
    agent, auth = register(client, admin)
    args = conversation(agent["agent_id"])
    session_id = client.post("/admin/sessions", headers=admin, json=args).json()["session_id"]
    llm_id, tool_id = "uchat:message-42:llm_1", "uchat:message-42:tool_1"
    completion = {"model": "soc-fixture-sales", "messages": [{"role": "user", "content": "lookup SKU-100"}]}
    tool = {"name": "discount_apply", "arguments": {"sku": "SKU-100", "percentage": 8}, "request_id": tool_id}

    def send_llm(session):
        return client.post("/v1/chat/completions", headers={
            **auth, "X-SOC-Session": session, "X-SOC-Request-ID": llm_id,
        }, json=completion)

    def send_tool(session):
        response = client.post("/v1/tools/call", headers=auth, json={**tool, "session_id": session})
        assert response.status_code == 200
        return response.json()

    pending = send_tool(session_id)["decision"]
    ticket = client.post(f"/admin/decisions/{pending['decision_id']}/approve", headers=admin,
                         json={"action_fingerprint": pending["action_fingerprint"]})
    assert ticket.status_code == 200
    with ThreadPoolExecutor(max_workers=8) as workers:
        llm_results = list(workers.map(lambda _: send_llm(session_id), range(8)))
        tool_results = list(workers.map(lambda _: send_tool(session_id), range(8)))
    assert sorted(r.status_code for r in llm_results) == [200] + [409] * 7
    assert all(r.json()["error"]["code"] == "REQUEST_ALREADY_CLAIMED" for r in llm_results if r.status_code == 409)
    assert sum(not r["decision"]["replayed"] for r in tool_results) == 1
    assert {r["decision"]["decision_id"] for r in tool_results} == {pending["decision_id"]}
    trace = client.get(f"/admin/decisions/{pending['decision_id']}/timeline", headers=admin).json()
    assert trace["confirmed_mock_executions"] == 1
    assert len([e for e in trace["events"] if e["event_type"] == "approval.consumed"]) == 1
    with core.db.read() as c:
        rows = c.execute("SELECT request_id,cost_units FROM soc_read_decisions WHERE session_id=?", (session_id,)).fetchall()
        assert {row["request_id"] for row in rows} == {llm_id, tool_id} and len(rows) == 2
        assert c.execute("SELECT budget_used FROM sessions WHERE session_id=?", (session_id,)).fetchone()[0] == sum(
            row["cost_units"] for row in rows
        )
        assert c.execute("SELECT COUNT(*) FROM events WHERE event_type='llm.outcome' AND session_id=?",
                         (session_id,)).fetchone()[0] == 1

    renewed = client.post("/admin/sessions", headers=admin, json={**args, "reuse_active": False})
    assert renewed.status_code == 201
    next_session = renewed.json()["session_id"]
    assert client.get(f"/v1/context/{session_id}", headers=auth).json()["status"] == "closed"
    duplicate_llm = send_llm(next_session)
    assert duplicate_llm.status_code == 403
    assert duplicate_llm.json()["error"]["code"] == "REQUEST_BOUND_TO_PREVIOUS_SESSION"
    assert send_tool(next_session)["decision"]["reason_code"] == "REQUEST_BOUND_TO_PREVIOUS_SESSION"
    assert client.get(f"/v1/context/{next_session}", headers=auth).json()["budget_used"] == 0


def test_v2_database_migration_preserves_named_operator_and_audit(tmp_path):
    db_path = tmp_path / "legacy.sqlite3"
    owner_id, owner_key, digest = issue_key(prefix="opk_")
    schema = SCHEMA.replace(", conversation_digest TEXT", "").replace(",'session_issuer'", "")
    with closing(sqlite3.connect(db_path)) as c:
        c.row_factory = sqlite3.Row
        c.executescript(schema)
        initialize_journal(c)
        c.execute("INSERT INTO operator_credentials VALUES(?,?,?,?,?,?,NULL)",
                  (owner_id, "old-owner", "owner", digest, 1, 4102444800))
        c.execute("INSERT INTO agents VALUES('old-agent','Old agent','python','[]','active',1,1)")
        c.execute("INSERT INTO sessions VALUES('old-lease','old-agent','old-task','sales','active',250,9,1,4102444800)")
        before = EventCollector.append(c, event_type="operator.credential_issued", source="identity",
                                       actor_type="operator", actor_id="bootstrap", details={"operator_id": owner_id})
        c.commit()
    settings = Settings(db_path=db_path, admin_key="synthetic-bootstrap-for-migration-fixture")
    for _ in range(2):
        with TestClient(create_app(settings)) as client:
            admin = {"Authorization": "Bearer " + owner_key}
            assert client.get("/admin/me", headers=admin).json()["operator_id"] == owner_id
            assert client.get(f"/admin/events/{before}", headers=admin).status_code == 200
            assert client.get("/admin/audit/verify", headers=admin).json()["status"] == "verified"
            original, = client.get("/admin/sessions", headers=admin, params={"session_id": "old-lease"}).json()
            assert (original["status"], original["budget_limit"], original["budget_used"]) == ("active", 250, 9)
            registered, _ = register(client, admin)
            issuer(client, admin, registered["agent_id"])


def test_commit_failure_denies_allow_and_preserves_a_session_during_rotation(environment, monkeypatch):
    client, admin, core = environment
    agent, auth = register(client, admin)
    payload = conversation(agent["agent_id"])
    session_id = client.post("/admin/sessions", headers=admin, json=payload).json()["session_id"]
    request_id = "uchat:commit-failure:tool_1"
    connect = sqlite3.connect

    class FailingCommit(sqlite3.Connection):
        def commit(self):
            if self.execute(
                "SELECT 1 FROM soc_read_decisions WHERE request_id=? UNION ALL SELECT 1 FROM sessions WHERE budget_limit=777",
                (request_id,),
            ).fetchone():
                raise sqlite3.OperationalError("Synthetic commit failure")
            return super().commit()

    with monkeypatch.context() as patch:
        patch.setattr(sqlite3, "connect", lambda *args, **kwargs: connect(*args, **kwargs, factory=FailingCommit))
        decision = client.post("/v1/decisions", headers=auth, json=action(session_id, request_id))
        assert decision.status_code == 503 and decision.json()["error"] == {
            "code": "AUDIT_WRITE_FAILED", "decision": "DENY",
        }
        rotation = client.post("/admin/sessions", headers=admin, json={
            **payload, "reuse_active": False, "budget_limit": 777,
        })
        assert rotation.status_code == 503 and rotation.json()["error"]["code"] == "AUDIT_WRITE_FAILED"
    state = client.get(f"/v1/context/{session_id}", headers=auth).json()
    assert state["status"] == "active" and state["budget_used"] == 0
    with core.db.read() as c:
        assert c.execute("SELECT 1 FROM soc_read_decisions WHERE request_id=?", (request_id,)).fetchone() is None
        assert c.execute("SELECT 1 FROM sessions WHERE budget_limit=777").fetchone() is None
    assert client.get("/admin/audit/verify", headers=admin).json()["status"] == "verified"
