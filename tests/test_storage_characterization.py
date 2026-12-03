"""Phase 1.0 behavior captured before the storage refactor."""

import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event

from app.actions import ChatRequest
from app.gateways import llm
from app.security import canonical_json

from .conftest import register


CHAT = {
    "model": "soc-fixture-sales",
    "messages": [{"role": "user", "content": "lookup SKU-100"}],
    "max_tokens": 32,
}


def chat(client, auth, session_id, request_id):
    return client.post(
        "/v1/chat/completions",
        headers={**auth, "X-SOC-Session": session_id, "X-SOC-Request-ID": request_id},
        json=CHAT,
    )


def chat_cost():
    body = ChatRequest.model_validate(CHAT).normalized()
    return 1 + len(canonical_json(body).encode("utf-8")) + CHAT["max_tokens"]


def test_parallel_duplicate_headers_charge_and_dispatch_once(environment, monkeypatch):
    client, admin, core = environment
    agent, auth = register(client, admin)
    session = agent["session_id"]
    barrier = Barrier(6)
    executions = []
    fixture = llm.fixture_completion

    def counted(body):
        executions.append(body)
        return fixture(body)

    monkeypatch.setattr(llm, "fixture_completion", counted)

    def send(_):
        barrier.wait(timeout=10)
        return chat(client, auth, session, "characterize-duplicate")

    with ThreadPoolExecutor(max_workers=6) as workers:
        replies = list(workers.map(send, range(6)))
    assert sorted(reply.status_code for reply in replies) == [200, 409, 409, 409, 409, 409]
    assert all(reply.json()["error"]["code"] == "REQUEST_ALREADY_CLAIMED"
               for reply in replies if reply.status_code == 409)
    assert len(executions) == 1
    assert client.get(f"/v1/context/{session}", headers=auth).json()["budget_used"] == chat_cost()
    with core.db.read() as connection:
        decision, = connection.execute(
            "SELECT decision_id, cost_units FROM decisions WHERE session_id=?", (session,)
        ).fetchall()
        assert decision["cost_units"] == chat_cost()
        assert connection.execute(
            "SELECT status FROM outcomes WHERE decision_id=?", (decision["decision_id"],)
        ).fetchone()[0] == "SUCCEEDED"
    assert client.get("/admin/audit/verify", headers=admin).json()["status"] == "verified"


def test_parallel_distinct_operations_compete_for_last_credit(environment):
    client, admin, core = environment
    agent, auth = register(client, admin, budget=2)
    session = agent["session_id"]

    def lookup(request_id):
        response = client.post("/v1/tools/call", headers=auth, json={
            "session_id": session, "request_id": request_id,
            "name": "catalog_lookup", "arguments": {"sku": "SKU-100"},
        })
        response.raise_for_status()
        return response.json()

    assert lookup("characterize-first-credit")["outcome"]["status"] == "SUCCEEDED"
    barrier = Barrier(6)

    def send(index):
        barrier.wait(timeout=10)
        return lookup(f"characterize-final-credit-{index}")

    with ThreadPoolExecutor(max_workers=6) as workers:
        results = list(workers.map(send, range(6)))
    assert sum(row["decision"]["decision"] == "ALLOW" for row in results) == 1
    denials = [row for row in results if row["decision"]["decision"] == "DENY"]
    assert len(denials) == 5
    assert all(row["decision"]["reason_code"] == "BUDGET_EXHAUSTED" and row["outcome"] is None
               for row in denials)
    state = client.get(f"/v1/context/{session}", headers=auth).json()
    assert state["budget_used"] == state["budget_limit"] == 2
    with core.db.read() as connection:
        assert connection.execute("SELECT COUNT(*) FROM mock_tool_runs").fetchone()[0] == 2
    assert client.get("/admin/audit/verify", headers=admin).json()["status"] == "verified"


def test_commit_fault_denies_before_dispatch_rolls_back_and_alerts(environment, monkeypatch, capsys):
    client, admin, core = environment
    agent, auth = register(client, admin)
    session = agent["session_id"]
    request_id = "characterize-commit-fault"
    connect = sqlite3.connect
    fixture = llm.fixture_completion
    executions = []

    def counted(body):
        executions.append(body)
        return fixture(body)

    class FailingCommit(sqlite3.Connection):
        def commit(self):
            if self.execute("SELECT 1 FROM soc_read_decisions WHERE request_id=?", (request_id,)).fetchone():
                raise sqlite3.OperationalError("Synthetic authorization commit failure")
            return super().commit()

    monkeypatch.setattr(llm, "fixture_completion", counted)
    capsys.readouterr()
    with monkeypatch.context() as fault:
        fault.setattr(sqlite3, "connect", lambda *args, **kw: connect(*args, **kw, factory=FailingCommit))
        denied = chat(client, auth, session, request_id)

    assert denied.status_code == 503
    assert denied.json()["error"] == {"code": "AUDIT_WRITE_FAILED", "decision": "DENY"}
    assert executions == []
    alerts = [json.loads(line) for line in capsys.readouterr().err.splitlines() if line.startswith("{")]
    assert any(row["channel"] == "operations" and row["code"] == "AUDIT_OR_STORE_WRITE_FAILED"
               for row in alerts)
    assert client.get(f"/v1/context/{session}", headers=auth).json()["budget_used"] == 0
    with core.db.read() as connection:
        assert connection.execute("SELECT 1 FROM soc_read_decisions WHERE request_id=?", (request_id,)).fetchone() is None
        assert connection.execute("SELECT COUNT(*) FROM outcomes").fetchone()[0] == 0
    assert chat(client, auth, session, request_id).status_code == 200
    assert len(executions) == 1
    assert client.get(f"/v1/context/{session}", headers=auth).json()["budget_used"] == chat_cost()
    assert client.get("/admin/audit/verify", headers=admin).json()["status"] == "verified"


def test_rotation_during_an_inflight_completion_keeps_original_claim(environment, monkeypatch):
    client, admin, core = environment
    agent, auth = register(client, admin)
    lease = {
        "agent_id": agent["agent_id"], "approved_task": "sales", "budget_limit": 3000,
        "external_conversation_id": "characterize-rotation", "reuse_active": True,
    }
    original = client.post("/admin/sessions", headers=admin, json=lease).raise_for_status().json()["session_id"]
    request_id = "characterize-inflight-claim"
    started, resume = Event(), Event()
    executions = []
    fixture = llm.fixture_completion

    def paused(body):
        executions.append(body)
        started.set()
        assert resume.wait(timeout=15)
        return fixture(body)

    monkeypatch.setattr(llm, "fixture_completion", paused)
    with ThreadPoolExecutor(max_workers=1) as worker:
        in_flight = worker.submit(chat, client, auth, original, request_id)
        try:
            assert started.wait(timeout=10)
            successor = client.post("/admin/sessions", headers=admin, json={**lease, "reuse_active": False})
            assert successor.status_code == 201
            renewed = successor.json()["session_id"]
            duplicate = chat(client, auth, renewed, request_id)
            assert duplicate.status_code == 403
            assert duplicate.json()["error"]["code"] == "REQUEST_BOUND_TO_PREVIOUS_SESSION"
        finally:
            resume.set()
        result = in_flight.result(timeout=10)

    assert result.status_code == 403
    assert result.json()["error"]["code"] == "MODEL_RESULT_CONTEXT_CHANGED"
    assert len(executions) == 1
    context = client.get(f"/v1/context/{original}", headers=auth).json()
    assert context["status"] == "closed" and context["budget_used"] == chat_cost()
    assert client.get(f"/v1/context/{renewed}", headers=auth).json()["budget_used"] == 0
    with core.db.read() as connection:
        payload, = connection.execute(
            "SELECT payload FROM soc_read_outcomes WHERE request_id=?", (request_id,)
        ).fetchone()
        assert json.loads(payload)["release_status"] == "withheld"
    assert client.get("/admin/audit/verify", headers=admin).json()["status"] == "verified"
