"""Exercise DLP with real policy, approval, gateway and audit paths."""

import csv
import io
import json
from concurrent.futures import ThreadPoolExecutor
from threading import Event

from fastapi.testclient import TestClient
import pytest

from app.dlp import inspect
from app.gateways import llm
from app.main import create_app
from app.security import issue_key
from .conftest import action, register
from .test_configured_inference import configured
from .test_gateways import call
from .test_session_issuance import issuer


POLICY_ROUTE = "/admin/dlp-policy"
EMAIL = "sample-customer@example.test"
REPLY_EMAIL = "sample-support@example.test"
CARD = "4111111111111111"  # Published payment test vector.
IBAN = "GB82 WEST 1234 5698 7654 32"  # Published format test vector.


def publish(client, admin, **changes):
    current = client.get(POLICY_ROUTE, headers=admin).raise_for_status().json()
    return client.put(POLICY_ROUTE, headers=admin, json={
        "expected_version": current["version"], "actions": current["actions"] | changes,
    }).raise_for_status().json()


def send_chat(client, auth, session, request_id, content):
    return client.post("/v1/chat/completions", headers={
        **auth, "X-SOC-Session": session, "X-SOC-Request-ID": request_id,
    }, json={
        "model": "soc-fixture-sales",
        "messages": [{"role": "user", "content": content}],
        "max_tokens": 32,
    })


def memory(client, auth, session, request_id, *, mode="write", key="dlp-note", **fields):
    return client.post(f"/v1/memory/{mode}", headers=auth, json={
        "session_id": session, "request_id": request_id, "key": key, **fields,
    }).raise_for_status().json()


def approve(client, operator, decision, *, fingerprint=None):
    return client.post(f"/admin/decisions/{decision['decision_id']}/approve", headers=operator, json={
        "action_fingerprint": decision["action_fingerprint"] if fingerprint is None else fingerprint,
    })


def spent(client, auth, session):
    return client.get(f"/v1/context/{session}", headers=auth).raise_for_status().json()["budget_used"]


def assert_absent(values, *surfaces):
    for surface in surfaces:
        payload = surface if isinstance(surface, bytes) else str(surface).encode("utf-8")
        if any(value.encode("utf-8") in payload for value in values):
            pytest.fail("Synthetic sensitive input reached an untrusted output or durable store")


def audit_surfaces(client, admin, core, capsys, caplog, *canaries):
    events = client.get("/admin/events", headers=admin, params={"limit": 500}).raise_for_status()
    decisions = client.get("/admin/decisions", headers=admin).raise_for_status()
    ndjson = client.get("/admin/export.ndjson", headers=admin).raise_for_status()
    table = client.get("/admin/export.csv", headers=admin).raise_for_status()
    assert table.headers["content-type"].startswith("text/csv")
    assert len(list(csv.DictReader(io.StringIO(table.text)))) == len(ndjson.text.splitlines())
    assert client.get("/admin/audit/verify", headers=admin).raise_for_status().json()["status"] == "verified"
    timelines = [
        client.get(f"/admin/decisions/{row['decision_id']}/timeline", headers=admin).raise_for_status().content
        for row in decisions.json()
    ]
    with core.db.read() as connection:
        sqlite_rows = "\n".join(connection.iterdump())
    captured = capsys.readouterr()
    wal = core.db.path.with_name(core.db.path.name + "-wal")
    try:
        wal_bytes = wal.read_bytes()
    except FileNotFoundError:
        wal_bytes = b""
    assert_absent(canaries, events.content, decisions.content, ndjson.content, table.content, *timelines,
                  sqlite_rows, core.db.path.read_bytes(), wal_bytes,
                  captured.out, captured.err, caplog.text)
    return events.json()


def test_model_masks_prompts_and_completions_before_dispatch_or_release(environment, monkeypatch, capsys, caplog):
    client, admin, core = environment
    agent, auth = register(client, admin)
    fixture = llm.fixture_completion
    calls = []

    def model(body):
        calls.append(body["messages"][0]["content"])
        response = fixture(body)
        response["choices"][0]["message"]["content"] = f"Reply to {REPLY_EMAIL}; reference {IBAN}."
        return response

    monkeypatch.setattr(llm, "fixture_completion", model)
    response = send_chat(client, auth, agent["session_id"], "model-dlp-mask", f"Contact {EMAIL}; card {CARD}.")
    content = response.raise_for_status().json()["choices"][0]["message"]["content"]
    assert len(calls) == 1 and calls[0].startswith("Contact ") and "card " in calls[0]
    assert content.startswith("Reply to ") and "reference " in content
    assert_absent((EMAIL, CARD), calls[0])
    assert_absent((REPLY_EMAIL, IBAN), response.content)
    events = audit_surfaces(client, admin, core, capsys, caplog, EMAIL, REPLY_EMAIL, CARD, IBAN)
    outcome = next(event["details"] for event in events if event["event_type"] == "llm.outcome")
    assert outcome["dlp_signal"] == "REDACTED" and outcome["release_status"] == "permitted"
    inspected = [event["details"] for event in events if event["details"].get("direction") in {"input", "output"}]
    assert any({"email", "payment_card"} <= set(record.get("categories", ())) for record in inspected)
    assert any({"email", "iban"} <= set(record.get("categories", ())) for record in inspected)


def test_owner_policy_is_versioned_and_block_precedes_budget_or_dispatch(environment, monkeypatch):
    client, admin, core = environment
    agent, auth = register(client, admin)
    _, issuer_auth = issuer(client, admin, agent["agent_id"])
    viewer = client.post("/admin/operators", headers=admin, json={
        "role": "viewer", "label": "dlp-reader-fixture",
    }).raise_for_status().json()
    viewer_auth = {"Authorization": f"Bearer {viewer['operator_token']}"}
    original = client.get(POLICY_ROUTE, headers=viewer_auth).raise_for_status().json()
    update = {"expected_version": original["version"], "actions": original["actions"] | {"email": "block"}}
    assert client.get(POLICY_ROUTE, headers=issuer_auth).status_code == 403
    assert client.get(POLICY_ROUTE, headers=auth).status_code == 401
    assert client.put(POLICY_ROUTE, headers=viewer_auth, json=update).status_code == 403
    published = client.put(POLICY_ROUTE, headers=admin, json=update).raise_for_status().json()
    assert published["version"] == original["version"] + 1 and published["actions"]["email"] == "block"
    assert client.put(POLICY_ROUTE, headers=admin, json=update).status_code == 409
    assert client.put(POLICY_ROUTE, headers=admin, json={
        "expected_version": published["version"], "actions": published["actions"] | {"soc_credential": "mask"},
    }).status_code == 422

    def must_not_dispatch(body):
        pytest.fail("Blocked content reached the model")

    monkeypatch.setattr(llm, "fixture_completion", must_not_dispatch)
    response = send_chat(client, auth, agent["session_id"], "model-dlp-block", f"Contact {EMAIL}.")
    assert response.status_code == 403 and response.json()["error"]["code"] == "SENSITIVE_CONTENT_BLOCKED"
    assert spent(client, auth, agent["session_id"]) == 0
    events = client.get("/admin/events", headers=admin).raise_for_status().json()
    assert any(event["details"].get("categories") == ["email"] for event in events)
    with core.db.read() as connection:
        assert connection.execute("SELECT COUNT(*) FROM outcomes").fetchone()[0] == 0


def test_masked_memory_approval_binds_effective_parameters_and_is_single_use(environment):
    client, admin, core = environment
    publish(client, admin, email="require_approval")
    agent, auth = register(client, admin, budget=10)
    responder = client.post("/admin/operators", headers=admin, json={
        "role": "responder", "label": "dlp-responder-fixture",
    }).raise_for_status().json()
    operator = {"Authorization": f"Bearer {responder['operator_token']}"}
    session = agent["session_id"]
    value = f"Save contact {EMAIL} for freight."
    first = memory(client, auth, session, "memory-dlp-review", value=value)
    decision = first["decision"]
    assert decision["decision"] == "REQUIRE_APPROVAL" and first["outcome"] is None
    pending = client.get("/admin/approvals/pending", headers=operator).raise_for_status()
    assert any(row["decision_id"] == decision["decision_id"] for row in pending.json())
    assert_absent((EMAIL,), pending.content)
    assert spent(client, auth, session) == 0
    accepted = approve(client, operator, decision).raise_for_status().json()

    altered = memory(client, auth, session, "memory-dlp-review", value=f"Delete contact {EMAIL} from freight.")
    assert altered["decision"]["decision"] == "DENY" and altered["outcome"] is None
    literal_mask = memory(client, auth, session, "memory-dlp-review", value=inspect(value).value)
    assert literal_mask["decision"]["decision"] == "DENY" and literal_mask["outcome"] is None
    assert spent(client, auth, session) == 0
    success = memory(client, auth, session, "memory-dlp-review", value=value)
    replay = memory(client, auth, session, "memory-dlp-review", value=value)
    assert success["outcome"]["status"] == "SUCCEEDED"
    assert success["decision"]["approval_id"] == accepted["approval_id"]
    assert replay["decision"]["replayed"] and replay["outcome"] == success["outcome"]
    assert spent(client, auth, session) == 1
    result = memory(client, auth, session, "memory-dlp-read", mode="read")["result"]
    assert result["value"].startswith("Save contact ") and result["value"].endswith(" for freight.")
    assert_absent((EMAIL,), result)
    with core.db.read() as connection:
        assert connection.execute("SELECT COUNT(*) FROM approvals WHERE consumed_at IS NOT NULL").fetchone()[0] == 1
        stored, = connection.execute("SELECT value FROM soc_read_memory_entries").fetchone()
        assert stored == result["value"]
        assert_absent((EMAIL,), "\n".join(connection.iterdump()))


def test_policy_revision_never_reuses_a_granted_dlp_approval(environment):
    client, admin, core = environment
    publish(client, admin, email="require_approval")
    agent, auth = register(client, admin, budget=10)
    session = agent["session_id"]
    value = f"Review {EMAIL} for this delivery."
    first = memory(client, auth, session, "prior-dlp-version", value=value)["decision"]
    assert first["decision"] == "REQUIRE_APPROVAL"
    approve(client, admin, first).raise_for_status()
    publish(client, admin, phone="block")
    rejected = memory(client, auth, session, "prior-dlp-version", value=value)
    assert rejected["decision"]["decision"] == "DENY" and rejected["outcome"] is None
    assert spent(client, auth, session) == 0
    fresh = memory(client, auth, session, "next-dlp-version", value=value)["decision"]
    assert fresh["decision"] == "REQUIRE_APPROVAL" and fresh["action_fingerprint"] != first["action_fingerprint"]
    assert approve(client, admin, fresh, fingerprint=first["action_fingerprint"]).status_code == 409
    with core.db.read() as connection:
        assert connection.execute("SELECT COUNT(*) FROM approvals WHERE consumed_at IS NOT NULL").fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM memory_entries").fetchone()[0] == 0


@pytest.mark.parametrize("operation", ["mask", "block", "require_approval"])
def test_tool_result_dlp_applies_before_storage_and_replay(environment, monkeypatch, capsys, caplog, operation):
    client, admin, core = environment
    publish(client, admin, email=operation)
    agent, auth = register(client, admin)
    gateway = client.app.state.tool_gateway
    perform = gateway._perform

    def fixture(connection, row, args):
        return perform(connection, row, args) | {"title": f"Demo stand, catalogue contact {EMAIL}"}

    monkeypatch.setattr(gateway, "_perform", fixture)
    one = call(client, auth, agent["session_id"], "tool-dlp-output").raise_for_status().json()
    two = call(client, auth, agent["session_id"], "tool-dlp-output").raise_for_status().json()
    assert two["decision"]["replayed"] and two["result"] == one["result"]
    assert one["outcome"]["status"] == "SUCCEEDED"
    if operation == "mask":
        assert one["result"]["title"].startswith("Demo stand, catalogue contact ")
        assert one["outcome"]["dlp_signal"] == "REDACTED"
        assert one["outcome"]["release_status"] == "permitted"
    else:
        assert one["result"] is None
        assert one["outcome"]["dlp_signal"] == "BLOCKED"
        assert one["outcome"]["release_status"] == "withheld"
    assert_absent((EMAIL,), one, two)
    with core.db.read() as connection:
        assert connection.execute("SELECT COUNT(*) FROM mock_tool_runs").fetchone()[0] == 1
    audit_surfaces(client, admin, core, capsys, caplog, EMAIL)


def test_tool_selector_is_never_retargeted_by_masking(environment, capsys, caplog):
    client, admin, core = environment
    agent, auth = register(client, admin)
    response = call(client, auth, agent["session_id"], "dlp-protected-sku", sku=CARD)
    if response.status_code == 200:
        assert response.json()["decision"]["decision"] == "DENY" and response.json()["result"] is None
    else:
        assert response.status_code in {403, 422}
    assert_absent((CARD,), response.content)
    assert spent(client, auth, agent["session_id"]) == 0
    audit_surfaces(client, admin, core, capsys, caplog, CARD)


def test_corrupt_policy_metadata_prevents_gateway_dispatch(environment, monkeypatch):
    client, admin, core = environment
    agent, auth = register(client, admin)
    valid = client.get(POLICY_ROUTE, headers=admin).raise_for_status().json()
    mutated = json.dumps(valid["actions"] | {"email": "block"})
    with core.db.write() as connection:
        connection.execute("UPDATE dlp_policies SET actions=? WHERE version=?", (mutated, valid["version"]))

    def must_not_dispatch(body):
        pytest.fail("The gateway dispatched with unauthenticated policy metadata")

    monkeypatch.setattr(llm, "fixture_completion", must_not_dispatch)
    blocked = send_chat(client, auth, agent["session_id"], "dlp-policy-corrupt", "Check stand.")
    assert blocked.status_code == 503 and blocked.json()["error"]["code"] == "DLP_POLICY_UNAVAILABLE"
    assert spent(client, auth, agent["session_id"]) == 0


def test_hard_soc_canary_cannot_be_overridden_by_mask_configuration(environment, capsys, caplog):
    client, admin, core = environment
    publish(client, admin, api_key="mask", bearer_credential="mask", service_token="mask")
    agent, auth = register(client, admin)
    _, canary, _ = issue_key()
    response = send_chat(client, auth, agent["session_id"], "always-block-canary", f"Demo token {canary}")
    assert response.status_code == 403
    assert_absent((canary,), response.content)
    assert spent(client, auth, agent["session_id"]) == 0
    audit_surfaces(client, admin, core, capsys, caplog, canary)


def test_new_event_is_masked_before_hashing_and_audit_export(environment, capsys, caplog):
    client, admin, core = environment
    _, canary, _ = issue_key()
    configured_canary = core.settings.admin_key
    with core.db.write_store() as repository:
        event_id = core.events.append(
            repository, event_type="synthetic.dlp_probe", source="content_guard", actor_type="service",
            details={"fixture": f"Contact {EMAIL}", "nested": [{"value": canary}, {"value": configured_canary}]},
        )
    event = client.get(f"/admin/events/{event_id}", headers=admin).raise_for_status().json()
    assert event["details"]["fixture"].startswith("Contact ")
    assert_absent((EMAIL, canary, configured_canary), event)
    events = audit_surfaces(client, admin, core, capsys, caplog, EMAIL, canary, configured_canary)
    assert any(row["event_id"] == event_id for row in events)
    ndjson = client.get("/admin/export.ndjson", headers=admin).raise_for_status().text
    record = next(row for row in map(json.loads, ndjson.splitlines()) if row["event_id"] == event_id)
    assert record["dlp_counts"]["email"] == 1 and record["dlp_counts"]["soc_credential"] == 1
    assert record["dlp_counts"]["configured_credential"] == 1
    table = client.get("/admin/export.csv", headers=admin).raise_for_status().text
    csv_record = next(row for row in csv.DictReader(io.StringIO(table)) if row["event_id"] == event_id)
    assert json.loads(csv_record["dlp_counts"]) == record["dlp_counts"]


def test_model_result_is_withheld_if_dlp_policy_changes_while_claim_is_in_flight(environment, monkeypatch):
    client, admin, _ = environment
    agent, auth = register(client, admin)
    entered, resume = Event(), Event()
    fixture = llm.fixture_completion

    def model(body):
        entered.set()
        assert resume.wait(10)
        return fixture(body)

    monkeypatch.setattr(llm, "fixture_completion", model)
    with ThreadPoolExecutor(max_workers=1) as worker:
        request = worker.submit(send_chat, client, auth, agent["session_id"], "in-flight-dlp-version", "Check stand.")
        try:
            assert entered.wait(10)
            publish(client, admin, email="block")
        finally:
            resume.set()
        response = request.result(timeout=10)
    assert response.status_code == 403
    events = client.get("/admin/events", headers=admin).raise_for_status().json()
    outcome = next(event for event in events if event["event_type"] == "llm.outcome")
    assert outcome["details"]["status"] == "SUCCEEDED" and outcome["details"]["release_status"] == "withheld"


@pytest.mark.parametrize("benign", [
    "Apply discount 15 after checking system order SKU-123.",
    "Set token budget 2048. The override is for demo thumbnails.",
    "A package was logged under checksum exercise 4111111111111112.",
    "IBAN checksum training code GB81WEST12345698765432 is invalid.",
    "Email search example: sales @ example dot test.",
    "Phone stand SKU-202-555-0197 is a catalogue reference.",
])
def test_hard_benign_prompt_is_passed_through_unchanged(environment, monkeypatch, benign):
    client, admin, _ = environment
    agent, auth = register(client, admin)
    fixture = llm.fixture_completion

    def verify(body):
        assert body["messages"][0]["content"] == benign
        return fixture(body)

    monkeypatch.setattr(llm, "fixture_completion", verify)
    send_chat(client, auth, agent["session_id"], "model-dlp-benign", benign).raise_for_status()


def test_analyst_masks_evidence_and_output_without_modifying_case(tmp_path, monkeypatch):
    settings = configured(tmp_path, analyst=True)
    app = create_app(settings)
    with TestClient(app) as client:
        admin = {"Authorization": f"Bearer {settings.admin_key}"}
        agent, auth = register(client, admin)
        client.post("/v1/decisions", headers=auth, json=action(
            agent["session_id"], "dlp-analyst-case", sku="SKU-200",
        )).raise_for_status()
        incident = client.get("/admin/incidents", headers=admin).raise_for_status().json()[0]
        url = f"/admin/incidents/{incident['incident_id']}"
        before = client.get(url, headers=admin).raise_for_status().json()
        real_detail = app.state.detector.detail

        def synthetic_legacy_detail(incident_id, **options):
            record = real_detail(incident_id, **options)
            record["evidence"][0]["explanation"] = f"Example evidence contact: {EMAIL}"
            return record

        def analyst(_request, body):
            facts = json.loads(body["messages"][1]["content"])
            assert facts[0]["explanation"].startswith("Example evidence contact: ")
            assert_absent((EMAIL,), body)
            return {"choices": [{"message": {"content": json.dumps({
                "summary": f"Evidence refers to {REPLY_EMAIL}.",
                "uncertainty": "The context is synthetic.",
                "citations": [facts[0]["event_id"]],
            })}}]}

        monkeypatch.setattr(app.state.detector, "detail", synthetic_legacy_detail)
        monkeypatch.setattr("app.analyst.bounded_upstream", analyst)
        response = client.post(f"{url}/summary", headers=admin, json={"external": True}).raise_for_status()
        summary = response.json()
        assert summary["source"] == "external_model" and summary["summary"].startswith("Evidence refers to ")
        assert_absent((EMAIL, REPLY_EMAIL), response.content)
        monkeypatch.setattr(app.state.detector, "detail", real_detail)
        after = client.get(url, headers=admin).raise_for_status().json()
        assert (after["status"], after["evidence"]) == (before["status"], before["evidence"])
