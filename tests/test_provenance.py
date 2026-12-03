"""Exercise server provenance, taint-bound dispatch, and additive WAL recovery."""

from concurrent.futures import ThreadPoolExecutor
import json
import secrets
import shutil
from threading import Event

from fastapi.testclient import TestClient
import httpx
import pytest

from app.config import Settings
from app.db import Database
from app.events import EventCollector
from app.gateways import catalogue, llm
from app.main import create_app
from app.provenance import SENSITIVE, UNTRUSTED_EXTERNAL, Source, evidence, external_egress, policy_restriction
from app.schemas import PolicyManifest, PolicyRule
from app.storage import migrations
from runtime_sdk.client import RuntimeClient
from scripts.backup_sqlite import backup_database
from .conftest import action, policy, register
from .test_configured_inference import configured
from .test_credential_broker import (
    ITEM, STORE_ENV, STORE_TOOL, STORE_URL, lease_environment, mock_upstream, register_brokered,
    settings_for_broker,
)
from .test_gateways import call
from .test_shadow import select_candidate, shadow_events
from .test_storage_migrations import journal_identity, populate_versionless, verify_audit_cli


TAINTED = ["untrusted_external", "sensitive"]
PRIVATE_FIXTURE = "fixture-contact-provenance@example.test"


def context(client, auth, session):
    return client.get(f"/v1/context/{session}", headers=auth).raise_for_status().json()


def ingest(client, auth, session, content, *, origin="file"):
    return client.post("/v1/runtime/ingest", headers=auth, json={
        "session_id": session, "content": content, "content_origin": origin,
    }).raise_for_status().json()


def lease(client, admin, agent_id, conversation):
    payload = {"agent_id": agent_id, "approved_task": "sales", "budget_limit": 50_000}
    if conversation is not None:
        payload["external_conversation_id"] = conversation
    return client.post("/admin/sessions", headers=admin, json=payload)


def approve(client, admin, decision):
    return client.post(f"/admin/decisions/{decision['decision_id']}/approve", headers=admin,
                       json={"action_fingerprint": decision["action_fingerprint"]})


def memory(client, auth, session, *, write=False, request_id):
    payload = {"session_id": session, "request_id": request_id, "key": "private-note"}
    if write:
        payload["value"] = "A synthetic note in the lease-private memory store."
    mode = "write" if write else "read"
    return client.post(f"/v1/memory/{mode}", headers=auth, json=payload).raise_for_status().json()


def chat(client, auth, session, request_id, model, content):
    return client.post("/v1/chat/completions", headers={
        **auth, "X-SOC-Session": session, "X-SOC-Request-ID": request_id,
    }, json={"model": model, "messages": [{"role": "system", "content": content}], "max_tokens": 32})


def outbound_policy(model, *, trifecta=None):
    manifest = policy()
    rule = next(rule for rule in manifest["rules"] if rule["kind"] == "llm")
    rule["targets"].append(model)
    if trifecta is not None:
        rule["lethal_trifecta"] = trifecta
    return manifest


@pytest.fixture
def provider_environment(tmp_path, monkeypatch):
    settings = configured(tmp_path)
    calls = []

    def provider(request, body):
        assert request.upstream_url == settings.upstream_url
        calls.append(body["messages"][0]["content"])
        return llm.fixture_completion(body)

    monkeypatch.setattr(llm, "bounded_upstream", provider)
    with TestClient(create_app(settings)) as client:
        yield client, {"Authorization": f"Bearer {settings.admin_key}"}, settings, calls


def test_restriction_is_deterministic_and_preserves_legacy_manifest_bytes():
    manifest = PolicyManifest.model_validate(policy())
    payload = manifest.model_dump(mode="json")
    assert all("taint_conditions" not in rule and "lethal_trifecta" not in rule for rule in payload["rules"])
    flags = UNTRUSTED_EXTERNAL | SENSITIVE
    rule = manifest.rules[2]
    assert not external_egress(rule.kind, rule.name, "soc-fixture-sales")
    assert external_egress(rule.kind, rule.name, "configured-fixture-model")
    assert external_egress("tool", STORE_TOOL, "SKU-100")
    assert policy_restriction(rule, UNTRUSTED_EXTERNAL, outbound=True) is None
    assert policy_restriction(rule, flags, outbound=False) is None
    assert policy_restriction(rule, flags, outbound=True).decision == "DENY"
    reviewed = PolicyRule.model_validate(payload["rules"][2] | {"lethal_trifecta": "require_approval"})
    assert policy_restriction(reviewed, flags, outbound=True).decision == "REQUIRE_APPROVAL"
    restricted = PolicyRule.model_validate(reviewed.model_dump() | {
        "taint_conditions": [{"when_all": ["sensitive"], "effect": "deny"}],
    })
    assert policy_restriction(restricted, flags, outbound=True).reason == "TAINT_POLICY_DENIED"
    assert evidence(Source.LOCAL_TOOL).trust_labels == ["trusted"]
    assert evidence(Source.LOCAL_TOOL).context_mask(flags) == flags
    withheld = evidence(Source.EXTERNAL_MODEL, sensitive=True, entered=False)
    assert withheld.trust_labels == TAINTED and withheld.context_mask(0) == 0


def test_sdk_observations_are_advisory_and_ingest_derives_labels(environment, monkeypatch):
    client, admin, core = environment
    agent, auth = register(client, admin)
    sid = agent["session_id"]
    with RuntimeClient(base_url="http://127.0.0.1:8765", agent_token=agent["agent_token"], session_id=sid) as sdk:
        monkeypatch.setattr(sdk._http, "post", lambda path, *, json: client.post(path, headers=auth, json=json))
        observation = sdk.observe("input_review", "completed", content_origin="email")
        assert observation["provenance"] == "agent_reported"
        assert context(client, auth, sid)["taint"] == []
        for endpoint, payload in (
            ("observe", {"observation_id": "false-claim", "category": "input_review", "result": "completed"}),
            ("ingest", {"content": "Synthetic input."}),
        ):
            spoofed = client.post(f"/v1/runtime/{endpoint}", headers=auth, json={
                **payload, "session_id": sid, "trust_label": "trusted", "taint": [],
            })
            assert spoofed.status_code == 422
        assert context(client, auth, sid)["taint"] == []
        captured = sdk.ingest(f"Read a synthetic memo for {PRIVATE_FIXTURE}", content_origin="web")
        assert captured["source"] == "sdk_input" and captured["labels"] == captured["taint"] == TAINTED
        plain = sdk.ingest("Another synthetic memo", content_origin="memory")
        assert plain["labels"] == ["untrusted_external"] and plain["taint"] == TAINTED

    event = client.get(f"/admin/events/{observation['event_id']}", headers=admin).raise_for_status().json()
    assert event["details"]["content_origin"] == "email"
    assert event["details"]["content_trust"] == "agent_reported_untrusted"
    with core.db.read() as connection:
        records = connection.execute("""SELECT p.source,p.observed_mask,p.active_mask,e.payload FROM provenance_records p
            JOIN soc_read_events e USING(tenant_id,event_id) WHERE p.session_id=? ORDER BY e.seq""", (sid,)).fetchall()
        assert [(row[0], row[1], row[2]) for row in records] == [("sdk_input", 3, 3), ("sdk_input", 1, 3)]
        assert json.loads(records[0]["payload"])["details"]["reported_origin"] == "web"
        assert PRIVATE_FIXTURE not in "\n".join(connection.iterdump())


def test_memory_lineage_and_taint_survive_rollover_without_crossing_scopes(environment):
    client, admin, core = environment
    agent, auth = register(client, admin)
    other, other_auth = register(client, admin)
    sid = lease(client, admin, agent["agent_id"], "bound-provenance").raise_for_status().json()["session_id"]
    other_lease = lease(client, admin, other["agent_id"], "bound-provenance").raise_for_status().json()["session_id"]
    clean = call(client, auth, sid, "local-trusted").raise_for_status().json()
    assert clean["outcome"]["status"] == "SUCCEEDED" and context(client, auth, sid)["taint"] == []
    written = memory(client, auth, sid, write=True, request_id="persist-note")
    assert context(client, auth, sid)["taint"] == ["untrusted_external"]
    read = memory(client, auth, sid, request_id="access-private-note")
    assert read["result"]["provenance_id"] == written["result"]["provenance_id"]
    assert context(client, auth, sid)["taint"] == TAINTED
    with core.db.read() as connection:
        sources = {row["source"]: row for row in connection.execute(
            "SELECT * FROM provenance_records WHERE tenant_id='default' AND session_id=?", (sid,),
        )}
        assert sources["local_tool"]["observed_mask"] == 0
        assert sources["memory_read"]["parent_provenance_id"] == sources["memory_write"]["provenance_id"]
        assert sources["memory_read"]["active_mask"] == 3

    state_url = f"/admin/sessions/{sid}/state"
    client.post(state_url, headers=admin, json={"state": "frozen"}).raise_for_status()
    assert lease(client, admin, agent["agent_id"], "bound-provenance").status_code == 409
    client.post(state_url, headers=admin, json={"state": "active"}).raise_for_status()
    assert context(client, auth, sid)["taint"] == TAINTED

    with core.db.write() as connection:
        connection.execute("UPDATE sessions SET expires_at=0 WHERE session_id=?", (sid,))
    new_sid = lease(client, admin, agent["agent_id"], "bound-provenance").raise_for_status().json()["session_id"]
    assert new_sid != sid and context(client, auth, new_sid)["taint"] == TAINTED
    assert memory(client, auth, new_sid, request_id="new-lease-read")["result"] is None
    assert context(client, auth, agent["session_id"])["taint"] == []
    assert context(client, other_auth, other_lease)["taint"] == []
    assert client.get(f"/v1/context/{new_sid}", headers=other_auth).status_code == 403
    assert client.post("/v1/runtime/ingest", headers=other_auth, json={
        "session_id": new_sid, "content": "Synthetic data from an unrelated agent",
    }).status_code == 403


def test_trifecta_hard_denial_precedes_dispatch_and_shadow_can_only_differ(provider_environment):
    client, admin, settings, calls = provider_environment
    model = settings.upstream_model
    agent, auth = register(client, admin, agent_policy=outbound_policy(model))
    sid = agent["session_id"]
    chat(client, auth, sid, "first-public-context", model, "Read a public summary.").raise_for_status()
    initial = context(client, auth, sid)
    assert initial["taint"] == ["untrusted_external"]
    selected = select_candidate(client, admin, agent["agent_id"], outbound_policy(model, trifecta="require_approval"))
    response = chat(client, auth, sid, "blocked-outbound", model, f"Review {PRIVATE_FIXTURE}")
    assert response.status_code == 403 and response.json()["error"]["code"] == "TAINT_TRIFECTA_DENIED"
    assert calls == ["Read a public summary."]
    current = context(client, auth, sid)
    assert current["taint"] == TAINTED and current["budget_used"] == initial["budget_used"]
    shadow, = shadow_events(client, admin)
    assert shadow["details"] == {
        "kind": "llm", "action": "chat_completions", "effective_version": 1, "effective_result": "DENY",
        "effective_reason_code": "TAINT_TRIFECTA_DENIED", "candidate_version": selected["change_id"],
        "would_be_decision": "would_require_approval", "taint": TAINTED,
    }


def test_egress_approval_binds_sanitized_action_and_dispatches_once(provider_environment):
    client, admin, settings, calls = provider_environment
    model = settings.upstream_model
    agent, auth = register(client, admin, agent_policy=outbound_policy(model, trifecta="require_approval"))
    sid = agent["session_id"]

    def request(content):
        return chat(client, auth, sid, "reviewed-egress", model, content)

    content = f"Review {PRIVATE_FIXTURE}"
    hold = request(content)
    assert hold.status_code == 403 and hold.json()["error"]["code"] == "TAINT_TRIFECTA_APPROVAL_REQUIRED"
    assert calls == [] and context(client, auth, sid)["budget_used"] == 0
    decision, = client.get("/admin/approvals/pending", headers=admin).raise_for_status().json()
    assert decision["taint"] == TAINTED and PRIVATE_FIXTURE not in str(decision)
    approved = approve(client, admin, decision).raise_for_status().json()
    assert request(content + " with a different operation").json()["error"]["code"] == "REQUEST_CONFLICT"
    with ThreadPoolExecutor(max_workers=2) as workers:
        replies = list(workers.map(request, [content, content]))
    assert sorted(response.status_code for response in replies) == [200, 409]
    assert len(calls) == 1 and calls[0].startswith("Review ") and PRIVATE_FIXTURE not in calls[0]
    trace = client.get(f"/admin/decisions/{decision['decision_id']}/timeline", headers=admin).raise_for_status().json()
    assert trace["decision"]["taint"] == TAINTED and trace["outcome"]["status"] == "SUCCEEDED"
    assert trace["approvals"][0]["approval_id"] == approved["approval_id"] and trace["approvals"][0]["consumed_at"] is not None
    assert len([e for e in trace["events"] if e["event_type"] == "approval.consumed"]) == 1


def test_new_taint_invalidates_grants_and_uncharged_condition_denial(environment):
    client, admin, core = environment
    manifest = policy()
    manifest["rules"][0]["taint_conditions"] = [{"when_all": ["untrusted_external"], "effect": "deny"}]
    manifest["rules"][1]["taint_conditions"] = [{"when_all": ["untrusted_external"], "effect": "require_approval"}]
    agent, auth = register(client, admin, agent_policy=manifest)
    sid = agent["session_id"]
    reserved = client.post("/v1/decisions", headers=auth, json=action(sid, "reserved-before-taint")).raise_for_status().json()
    assert reserved["state"] == "reserved" and reserved["cost_units"] == 1
    pending = call(client, auth, sid, "review-before-taint", name="discount_apply", sku="SKU-100", percentage=5).raise_for_status().json()["decision"]
    assert pending["decision"] == "REQUIRE_APPROVAL"
    approve(client, admin, pending).raise_for_status()
    ingest(client, auth, sid, "External memo")
    assert client.get("/admin/approvals/pending", headers=admin).raise_for_status().json() == []
    assert approve(client, admin, pending).json()["error"]["code"] == "APPROVAL_CONTEXT_CHANGED"
    for request_id, name, args in (
        ("reserved-before-taint", "catalog_lookup", {}),
        ("review-before-taint", "discount_apply", {"sku": "SKU-100", "percentage": 5}),
    ):
        denied = call(client, auth, sid, request_id, name=name, **args).raise_for_status().json()
        assert denied["decision"]["reason_code"] == "TAINT_CONTEXT_CHANGED" and denied["outcome"] is None
    denied = call(client, auth, sid, "deny-in-untrusted-context").raise_for_status().json()
    assert denied["decision"]["reason_code"] == "TAINT_POLICY_DENIED" and denied["outcome"] is None
    assert context(client, auth, sid)["budget_used"] == 0
    fresh = call(client, auth, sid, "review-in-new-context", name="discount_apply", sku="SKU-100", percentage=5).raise_for_status().json()["decision"]
    assert fresh["decision"] == "REQUIRE_APPROVAL" and fresh["action_fingerprint"] != pending["action_fingerprint"]
    assert approve(client, admin, fresh | {"action_fingerprint": pending["action_fingerprint"]}).status_code == 409
    with core.db.read() as connection:
        assert connection.execute("SELECT COUNT(*) FROM mock_tool_runs").fetchone()[0] == 0
        assert connection.execute("SELECT consumed_at FROM approvals").fetchone()[0] is None


def test_taint_changes_during_legacy_credential_resolution_prevent_send(provider_environment, monkeypatch):
    client, admin, settings, calls = provider_environment
    agent, auth = register(client, admin, agent_policy=outbound_policy(settings.upstream_model))
    sid = agent["session_id"]
    broker = client.app.state.core.broker
    resolve = broker.resolve
    entered, resume = Event(), Event()

    def paused(*args, **kwargs):
        entered.set()
        assert resume.wait(10)
        return resolve(*args, **kwargs)

    monkeypatch.setattr(broker, "resolve", paused)
    with ThreadPoolExecutor(max_workers=1) as worker:
        result = worker.submit(chat, client, auth, sid, "claim-before-taint", settings.upstream_model, "Review a public memo")
        try:
            assert entered.wait(10)
            assert ingest(client, auth, sid, PRIVATE_FIXTURE)["taint"] == TAINTED
        finally:
            resume.set()
        response = result.result(timeout=10)
    assert response.json()["error"]["code"] == "EXECUTION_CONTEXT_CHANGED" and calls == []


def test_brokered_tool_output_is_untrusted_and_later_egress_is_gated(tmp_path, monkeypatch):
    settings = settings_for_broker(tmp_path)
    lease_environment(monkeypatch, STORE_ENV, secrets.token_urlsafe(32), "catalogue.read", STORE_URL)
    calls = []

    def upstream(request):
        calls.append(request.method)
        return httpx.Response(200, json=ITEM)

    mock_upstream(monkeypatch, catalogue, upstream)
    storage = create_app(settings)
    with TestClient(storage) as client:
        admin = {"Authorization": f"Bearer {settings.admin_key}"}
        agent, auth = register_brokered(client, admin)
        sid = agent["session_id"]
        assert context(client, auth, sid)["taint"] == []
        first = call(client, auth, sid, "external-source", name=STORE_TOOL).raise_for_status().json()
        assert first["result"] == ITEM and context(client, auth, sid)["taint"] == ["untrusted_external"]
        assert ingest(client, auth, sid, PRIVATE_FIXTURE)["taint"] == TAINTED
        second = call(client, auth, sid, "external-trifecta", name=STORE_TOOL).raise_for_status().json()
        assert second["decision"]["reason_code"] == "TAINT_TRIFECTA_DENIED" and second["outcome"] is None
        assert calls == ["GET"]


@pytest.mark.parametrize("email_action,expected_taint", [("mask", TAINTED), ("block", ["untrusted_external"])])
def test_only_released_dlp_output_changes_context(provider_environment, monkeypatch, email_action, expected_taint):
    client, admin, settings, _ = provider_environment
    current = client.get("/admin/dlp-policy", headers=admin).raise_for_status().json()
    client.put("/admin/dlp-policy", headers=admin, json={
        "expected_version": current["version"], "actions": current["actions"] | {"email": email_action},
    }).raise_for_status()

    def provider(_request, body):
        reply = llm.fixture_completion(body)
        reply["choices"][0]["message"]["content"] = f"Synthetic result for {PRIVATE_FIXTURE}"
        return reply

    monkeypatch.setattr(llm, "bounded_upstream", provider)
    agent, auth = register(client, admin, agent_policy=outbound_policy(settings.upstream_model))
    sid = agent["session_id"]
    response = chat(client, auth, sid, "provider-sensitive-result", settings.upstream_model, "Read a public note")
    assert response.status_code == (200 if email_action == "mask" else 403)
    assert PRIVATE_FIXTURE not in response.text
    assert context(client, auth, sid)["taint"] == expected_taint
    events = client.get("/admin/events", headers=admin).raise_for_status().json()
    result = next(event for event in events if event["event_type"] == "llm.outcome")
    assert result["details"]["data_provenance"]["labels"] == TAINTED
    assert result["details"]["data_provenance"]["entered_session"] == (email_action == "mask")
    assert result["details"]["taint"] == expected_taint


def test_provenance_storage_failure_rolls_back_taint_budget_and_authorization(environment, monkeypatch):
    client, admin, core = environment
    agent, auth = register(client, admin)
    sid = agent["session_id"]
    initial = core.db.verify_integrity()

    def unexpected(_body):
        pytest.fail("A provenance write failure reached dispatch")

    monkeypatch.setattr(llm, "fixture_completion", unexpected)
    with core.db.write() as connection:
        connection.execute("""CREATE TRIGGER fail_provenance BEFORE INSERT ON provenance_records BEGIN
            SELECT RAISE(ABORT,'synthetic provenance storage failure'); END""")
    response = chat(client, auth, sid, "provenance-transaction-fault", "soc-fixture-sales", "Synthetic content")
    assert response.status_code == 503 and response.json()["error"]["code"] == "AUDIT_WRITE_FAILED"
    state = context(client, auth, sid)
    assert state["taint"] == [] and state["budget_used"] == 0
    assert journal_identity(core.db.verify_integrity()) == journal_identity(initial)
    with core.db.read() as connection:
        assert connection.execute("SELECT COUNT(*) FROM decisions WHERE session_id=?", (sid,)).fetchone()[0] == 0


def test_populated_0007_upgrade_and_wal_restore_preserve_audit_and_conversation(tmp_path, monkeypatch):
    path = tmp_path / "pre-provenance.sqlite3"
    populate_versionless(path)
    database = Database(path)
    with monkeypatch.context() as previous:
        previous.setattr(migrations, "MIGRATIONS", migrations.MIGRATIONS[:6])
        database.initialize()
    with database.write_store() as repository:
        EventCollector.append(repository, event_type="data.guard_redacted", source="content_guard", actor_type="service",
                              agent_id="legacy-agent", session_id="legacy-session", details={"direction": "input"})
    rollback = tmp_path / "rollback.sqlite3"
    before = journal_identity(backup_database(path, rollback))
    with monkeypatch.context() as phase_22:
        phase_22.setattr(migrations, "MIGRATIONS", migrations.MIGRATIONS[:7])
        database.initialize()
        database.initialize()
    assert journal_identity(verify_audit_cli(path)) == before
    with database.read() as connection:
        assert connection.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0] == "0007"
        assert connection.execute("SELECT COUNT(*) FROM schema_migrations WHERE version='0007'").fetchone()[0] == 1
        assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
        assert connection.execute("SELECT COUNT(*) FROM provenance_records").fetchone()[0] == 0

    settings = Settings(db_path=path, admin_key=secrets.token_urlsafe(32))
    admin = {"Authorization": f"Bearer {settings.admin_key}"}
    snapshot = tmp_path / "with-provenance.sqlite3"
    with TestClient(create_app(settings)) as client, database.read() as reader:
        new_legacy = lease(client, admin, "legacy-agent", "legacy-conversation").raise_for_status().json()["session_id"]
        scopes = client.get("/admin/sessions", headers=admin, params={"session_id": new_legacy}).raise_for_status().json()
        assert scopes[0]["taint"] == TAINTED
        agent, auth = register(client, admin)
        sid = agent["session_id"]
        reader.execute("BEGIN")
        assert reader.execute("SELECT COUNT(*) FROM provenance_records").fetchone()[0] == 0
        captured = ingest(client, auth, sid, PRIVATE_FIXTURE)
        assert reader.execute("SELECT COUNT(*) FROM provenance_records").fetchone()[0] == 0
        assert path.with_suffix(".sqlite3-wal").stat().st_size > 0
        after = journal_identity(backup_database(path, snapshot))

    restored = tmp_path / "restored.sqlite3"
    shutil.copy2(snapshot, restored)
    report = verify_audit_cli(restored, key_dir=client.app.state.core.db.key_provider.directory)
    assert report["canonical_versions"] == [0, 1] and journal_identity(report) == after
    with Database(restored).read() as connection:
        record = connection.execute("SELECT provenance_id,active_mask FROM provenance_records").fetchone()
        assert (record[0], record[1]) == (captured["provenance_id"], 3)
    assert journal_identity(verify_audit_cli(rollback)) == before
    with Database(rollback).read() as connection:
        assert connection.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0] == "0006"
