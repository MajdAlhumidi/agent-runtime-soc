"""Candidate policy evaluation against the live authorization and governance paths."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
import shutil
import sqlite3
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import Mock

from fastapi.testclient import TestClient
import pytest

from app.gateways import llm
from app.main import create_app
from app.schemas import ActionRequest, PolicyManifest
from app.security import canonical_json, fingerprint
from app.shadow import record_evaluation
from app.storage.statements import Statement
from scripts.backup_sqlite import backup_database, verify_database
from .conftest import policy, register
from .test_gateways import call
from .test_storage_characterization import chat, chat_cost
from .test_v2_identity_governance import issue
from .test_v2_posture_response import configure_response


def create_candidate(client, admin, agent_id, manifest):
    return client.post(
        f"/admin/agents/{agent_id}/policy-drafts",
        headers=admin,
        json={"expected_version": 1, "policy": manifest},
    ).raise_for_status().json()


def reference(candidate):
    return {field: candidate[field] for field in ("change_id", "candidate_digest")}


def select_candidate(client, admin, agent_id, manifest):
    candidate = create_candidate(client, admin, agent_id, manifest)
    response = client.put(f"/admin/agents/{agent_id}/shadow", headers=admin, json=reference(candidate))
    assert response.status_code == 200
    return candidate


def shadow_events(client, operator):
    rows = client.get("/admin/events", headers=operator).raise_for_status().json()
    return [row for row in rows if row["event_type"] == "policy.shadow_evaluated"]


def budget_used(client, agent_auth, session):
    return client.get(f"/v1/context/{session}", headers=agent_auth).raise_for_status().json()["budget_used"]


@pytest.mark.parametrize(
    ("effective_targets", "candidate_targets", "candidate_approval", "live", "shadow"),
    [
        (["SKU-100"], ["SKU-200"], False, "ALLOW", "would_deny"),
        (["SKU-100"], ["SKU-100"], True, "ALLOW", "would_require_approval"),
        (["SKU-200"], ["SKU-100"], False, "DENY", "would_allow"),
    ],
)
def test_candidate_disagreement_keeps_live_dispatch_and_cost(
    environment, effective_targets, candidate_targets, candidate_approval, live, shadow,
):
    client, admin, core = environment
    effective = policy(lookup_targets=effective_targets, cost=2)
    agent, auth = register(client, admin, budget=10, agent_policy=effective)
    session = agent["session_id"]
    alternate = policy(lookup_targets=candidate_targets, cost=9)
    alternate["rules"][0]["require_approval"] = candidate_approval
    candidate = select_candidate(client, admin, agent["agent_id"], alternate)

    original = call(client, auth, session, "shadow-disagreement").raise_for_status().json()
    duplicate = call(client, auth, session, "shadow-disagreement").raise_for_status().json()
    assert original["decision"]["decision"] == live
    assert duplicate["decision"]["replayed"]
    assert original["decision"]["decision_id"] == duplicate["decision"]["decision_id"]
    if live == "ALLOW":
        assert original["outcome"]["status"] == "SUCCEEDED"
        assert original["decision"]["cost_units"] == 2
    else:
        assert original["decision"]["reason_code"] == "ACTION_NOT_PERMITTED"
        assert original["outcome"] is None
    assert budget_used(client, auth, session) == (2 if live == "ALLOW" else 0)

    with core.db.read() as connection:
        assert connection.execute("SELECT COUNT(*) FROM mock_tool_runs").fetchone()[0] == (live == "ALLOW")
        assert connection.execute("SELECT COUNT(*) FROM approvals").fetchone()[0] == 0
    evaluation, = shadow_events(client, admin)
    assert evaluation["agent_id"] == agent["agent_id"]
    assert evaluation["decision_id"] == original["decision"]["decision_id"]
    assert evaluation.get("request_id") is None and evaluation.get("actor_id") is None
    assert evaluation["details"]["kind"] == "tool"
    assert evaluation["details"]["action"] == "catalog_lookup"
    assert evaluation["details"]["effective_version"] == 1
    assert evaluation["details"]["effective_result"] == live
    assert evaluation["details"]["effective_reason_code"] == original["decision"]["reason_code"]
    assert evaluation["details"]["candidate_version"] == candidate["change_id"]
    assert evaluation["details"]["would_be_decision"] == shadow
    assert agent["agent_token"] not in json.dumps(evaluation)


def test_duplicate_llm_header_dispatches_and_records_shadow_once(environment, monkeypatch):
    client, admin, _ = environment
    agent, auth = register(client, admin)
    session = agent["session_id"]
    alternate = policy()
    alternate["rules"] = [rule for rule in alternate["rules"] if rule["kind"] != "llm"]
    select_candidate(client, admin, agent["agent_id"], alternate)
    barrier = Barrier(4)
    calls = []
    completion = llm.fixture_completion

    def counted(body):
        calls.append(body)
        return completion(body)

    def duplicate(_):
        barrier.wait(timeout=10)
        return chat(client, auth, session, "shadow-llm-duplicate")

    monkeypatch.setattr(llm, "fixture_completion", counted)
    with ThreadPoolExecutor(max_workers=4) as workers:
        replies = list(workers.map(duplicate, range(4)))
    assert sorted(reply.status_code for reply in replies) == [200, 409, 409, 409]
    assert all(reply.json()["error"]["code"] == "REQUEST_ALREADY_CLAIMED"
               for reply in replies if reply.status_code == 409)
    assert len(calls) == 1 and budget_used(client, auth, session) == chat_cost()
    evaluation, = shadow_events(client, admin)
    assert evaluation["decision_id"] == next(reply.headers["X-SOC-Decision-ID"] for reply in replies
                                              if reply.status_code == 200)
    assert evaluation["details"]["kind"] == "llm"
    assert evaluation["details"]["effective_result"] == "ALLOW"
    assert evaluation["details"]["would_be_decision"] == "would_deny"
    assert evaluation.get("request_id") is None


def test_permissive_candidate_does_not_bypass_or_duplicate_human_approval(environment):
    client, admin, core = environment
    agent, auth = register(client, admin, budget=10)
    session = agent["session_id"]
    alternate = policy()
    alternate["rules"][1]["require_approval"] = False
    select_candidate(client, admin, agent["agent_id"], alternate)
    arguments = {"sku": "SKU-100", "percentage": 5}

    def apply(**kwargs):
        return call(client, auth, session, "shadow-human-approval", "discount_apply", **kwargs).raise_for_status().json()

    pending = apply(**arguments)
    decision = pending["decision"]
    assert decision["decision"] == "REQUIRE_APPROVAL" and pending["outcome"] is None
    assert apply(**arguments)["decision"]["replayed"]
    assert budget_used(client, auth, session) == 0
    grant = client.post(
        f"/admin/decisions/{decision['decision_id']}/approve",
        headers=admin,
        json={"action_fingerprint": decision["action_fingerprint"]},
    ).raise_for_status().json()
    different = apply(**{**arguments, "percentage": 6})
    assert different["decision"]["decision"] == "DENY"
    assert different["decision"]["reason_code"] == "REQUEST_CONFLICT" and different["outcome"] is None
    assert budget_used(client, auth, session) == 0

    with ThreadPoolExecutor(max_workers=4) as workers:
        results = list(workers.map(lambda _: apply(**arguments), range(6)))
    successful = [r for r in results if r["outcome"] and r["outcome"]["status"] == "SUCCEEDED"]
    assert successful and all(r["decision"]["approval_id"] == grant["approval_id"] for r in successful)
    assert budget_used(client, auth, session) == 3
    with core.db.read() as connection:
        assert connection.execute("SELECT COUNT(*) FROM approvals WHERE consumed_at IS NOT NULL").fetchone()[0] == 1
        assert connection.execute("SELECT COUNT(*) FROM mock_tool_runs").fetchone()[0] == 1
    evaluation, = shadow_events(client, admin)
    assert evaluation["decision_id"] == decision["decision_id"]
    assert evaluation["details"]["effective_result"] == "REQUIRE_APPROVAL"
    assert evaluation["details"]["would_be_decision"] == "would_allow"
    assert client.get("/admin/audit/verify", headers=admin).raise_for_status().json()["status"] == "verified"


def test_effective_budget_freeze_outlives_expiry_with_candidate_selected(environment):
    client, admin, core = environment
    agent, auth = register(client, admin, agent_policy=policy(cost=2))
    lease = {
        "agent_id": agent["agent_id"], "approved_task": "sales", "budget_limit": 3,
        "external_conversation_id": "shadow-freeze-conversation", "reuse_active": True,
    }
    session = client.post("/admin/sessions", headers=admin, json=lease).raise_for_status().json()["session_id"]
    select_candidate(client, admin, agent["agent_id"], policy(cost=1))
    configure_response(client, admin, agent["agent_id"]).raise_for_status()
    permitted = call(client, auth, session, "shadow-budget-first").raise_for_status().json()
    assert permitted["decision"]["cost_units"] == 2 and permitted["outcome"]["status"] == "SUCCEEDED"
    denied = call(client, auth, session, "shadow-budget-last").raise_for_status().json()
    assert denied["decision"]["reason_code"] == "BUDGET_EXHAUSTED" and denied["outcome"] is None
    assert budget_used(client, auth, session) == 2
    assert client.get(f"/v1/context/{session}", headers=auth).json()["status"] == "frozen"
    events = shadow_events(client, admin)
    rejected = next(row for row in events if row["decision_id"] == denied["decision"]["decision_id"])
    assert rejected["details"]["effective_result"] == "DENY"
    assert rejected["details"]["would_be_decision"] == "would_allow"

    with core.db.write() as connection:
        connection.execute("UPDATE sessions SET expires_at=0 WHERE session_id=?", (session,))
    retry = client.post("/admin/sessions", headers=admin, json=lease)
    assert retry.status_code == 409 and retry.json()["error"]["code"] == "SESSION_FROZEN"
    frozen = call(client, auth, session, "shadow-frozen").raise_for_status().json()
    assert frozen["decision"]["reason_code"] == "SESSION_NOT_ACTIVE"
    assert shadow_events(client, admin) == events


def test_shadow_audit_commit_fault_denies_and_rolls_back_before_dispatch(environment, monkeypatch, capsys):
    client, admin, core = environment
    agent, auth = register(client, admin, budget=10)
    session = agent["session_id"]
    select_candidate(client, admin, agent["agent_id"], policy(lookup_targets=["SKU-200"]))
    request_id = "shadow-commit-failure"
    connect = sqlite3.connect
    gateway = client.app.state.tool_gateway
    perform = gateway._perform
    executions = []

    def observed(connection, row, arguments):
        executions.append(row["decision_id"])
        return perform(connection, row, arguments)

    class BrokenCommit(sqlite3.Connection):
        def commit(self):
            shadow = self.execute(
                """SELECT 1 FROM events e
                   JOIN soc_read_decisions d ON e.tenant_id=d.tenant_id AND e.decision_id=d.decision_id
                   WHERE e.event_type='policy.shadow_evaluated' AND d.request_id=?""",
                (request_id,),
            ).fetchone()
            if shadow:
                raise sqlite3.OperationalError("Synthetic shadow-journal commit failure")
            return super().commit()

    monkeypatch.setattr(gateway, "_perform", observed)
    capsys.readouterr()
    with monkeypatch.context() as failure:
        failure.setattr(sqlite3, "connect", lambda *args, **kwargs: connect(*args, **kwargs, factory=BrokenCommit))
        denied = call(client, auth, session, request_id)

    assert denied.status_code == 503
    assert denied.json()["error"] == {"code": "AUDIT_WRITE_FAILED", "decision": "DENY"}
    assert executions == []
    alerts = [json.loads(line) for line in capsys.readouterr().err.splitlines() if line.startswith("{")]
    assert any(alert["channel"] == "operations" and alert["code"] == "AUDIT_OR_STORE_WRITE_FAILED" for alert in alerts)
    assert budget_used(client, auth, session) == 0
    assert shadow_events(client, admin) == []
    with core.db.read() as connection:
        assert connection.execute("SELECT 1 FROM soc_read_decisions WHERE request_id=?", (request_id,)).fetchone() is None
    confirmed = call(client, auth, session, request_id).raise_for_status().json()
    assert confirmed["outcome"]["status"] == "SUCCEEDED"
    assert executions == [confirmed["decision"]["decision_id"]]
    assert budget_used(client, auth, session) == 1
    assert len(shadow_events(client, admin)) == 1
    assert client.get("/admin/audit/verify", headers=admin).raise_for_status().json()["status"] == "verified"


def test_shadow_selection_enforces_agent_scope_and_operator_role(environment):
    client, admin, _ = environment
    agent, auth = register(client, admin)
    another, _ = register(client, admin)
    candidate = create_candidate(client, admin, agent["agent_id"], policy())
    select_url = f"/admin/agents/{agent['agent_id']}/shadow"
    other_url = f"/admin/agents/{another['agent_id']}/shadow"
    stop_url = f"{select_url}/{candidate['change_id']}"
    history_url = f"/admin/agents/{agent['agent_id']}/policies"
    _, reader = issue(client, admin, "viewer")
    issuer = client.post("/admin/operators", headers=admin, json={
        "label": "shadow-issuer", "role": "session_issuer", "allowed_agent_ids": [agent["agent_id"]],
    }).raise_for_status().json()
    issuer_auth = {"Authorization": f"Bearer {issuer['operator_token']}"}

    assert client.put(select_url, headers=auth, json=reference(candidate)).status_code == 401
    for forbidden in (reader, issuer_auth):
        assert client.put(select_url, headers=forbidden, json=reference(candidate)).status_code == 403
    assert client.put(other_url, headers=admin, json=reference(candidate)).status_code in {404, 409}
    altered_digest = "".join("0" if char != "0" else "1" for char in candidate["candidate_digest"])
    altered = client.put(
        select_url, headers=admin, json={**reference(candidate), "candidate_digest": altered_digest},
    )
    assert altered.status_code == 409 and altered.json()["error"]["code"] == "POLICY_CANDIDATE_CHANGED"
    assert client.put(select_url, headers=admin, json=reference(candidate)).status_code == 200
    assert client.delete(stop_url, headers=reader).status_code == 403
    history = client.get(history_url, headers=reader).raise_for_status().json()
    assert history["active_version"] == 1
    assert history["shadow_candidate"]["change_id"] == candidate["change_id"]
    assert next(change for change in history["changes"] if change["change_id"] == candidate["change_id"])["shadowed"]
    denied = call(client, {}, agent["session_id"], "shadow-no-auth")
    assert denied.status_code == 401
    assert shadow_events(client, admin) == []

    assert client.delete(stop_url, headers=admin).status_code == 204
    assert client.get(history_url, headers=reader).raise_for_status().json()["shadow_candidate"] is None
    call(client, auth, agent["session_id"], "shadow-stopped").raise_for_status()
    assert shadow_events(client, admin) == []


def test_shadow_promotion_needs_exact_review_and_audited_reason_after_stop(environment):
    client, admin, _ = environment
    agent, auth = register(client, admin)
    alternate = policy(lookup_targets=["SKU-200"])
    candidate = select_candidate(client, admin, agent["agent_id"], alternate)
    _, analyst = issue(client, admin, "analyst")
    governance = f"/admin/policy-changes/{candidate['change_id']}"
    digest = {"candidate_digest": candidate["candidate_digest"]}
    reason = "Reviewed catalogue scope after observing the pilot"
    valid = {**digest, "reason": reason}

    assert client.post(governance + "/activate", headers=admin, json=valid).status_code == 409
    assert client.post(
        governance + "/review", headers=admin, json={**digest, "verdict": "approve"},
    ).status_code == 409
    reviewed = client.post(governance + "/review", headers=analyst, json={**digest, "verdict": "approve"})
    assert reviewed.raise_for_status().json()["state"] == "reviewed"
    stop_url = f"/admin/agents/{agent['agent_id']}/shadow/{candidate['change_id']}"
    assert client.delete(stop_url, headers=admin).status_code == 204

    bypass = client.put(f"/admin/agents/{agent['agent_id']}/policy", headers=admin, json=alternate)
    assert bypass.status_code == 409 and bypass.json()["error"]["code"] == "SHADOW_REVIEW_REQUIRED"

    clone = create_candidate(client, admin, agent["agent_id"], alternate)
    assert clone["change_id"] != candidate["change_id"]
    assert clone["candidate_digest"] == candidate["candidate_digest"] and clone["shadowed"]
    clone_url = f"/admin/policy-changes/{clone['change_id']}"
    client.post(clone_url + "/review", headers=analyst, json={**digest, "verdict": "approve"}).raise_for_status()
    clone_missing = client.post(clone_url + "/activate", headers=admin, json=digest)
    assert clone_missing.status_code == 422
    assert clone_missing.json()["error"]["code"] == "SHADOW_PROMOTION_REASON_REQUIRED"

    missing = client.post(governance + "/activate", headers=admin, json=digest)
    assert missing.status_code == 422 and missing.json()["error"]["code"] == "SHADOW_PROMOTION_REASON_REQUIRED"
    assert client.post(governance + "/activate", headers=analyst, json=valid).status_code == 403
    assert client.post(governance + "/activate", headers=admin, json={**digest, "reason": " "}).status_code == 422
    secret_reason = client.post(
        governance + "/activate", headers=admin, json={**digest, "reason": f"Fixture {agent['agent_token']}"},
    )
    assert secret_reason.status_code == 422
    assert call(client, auth, agent["session_id"], "before-shadow-promotion").json()["decision"]["decision"] == "ALLOW"

    promoted = client.post(governance + "/activate", headers=admin, json={**valid, "reason": f" {reason} "})
    assert promoted.raise_for_status().json()["activated_version"] == 2
    after = call(client, auth, agent["session_id"], "after-shadow-promotion").raise_for_status().json()
    assert after["decision"]["decision"] == "DENY"
    assert after["decision"]["policy_version"] == 2
    events = client.get("/admin/events", headers=admin).raise_for_status().json()
    activation, = [event for event in events if event["event_type"] == "policy.activated"]
    assert activation["details"]["change_id"] == candidate["change_id"]
    assert activation["details"]["reason"] == reason
    assert agent["agent_token"] not in json.dumps(events)


def test_corrupt_candidate_yields_unavailable_evidence_and_keeps_effective_policy(environment):
    client, admin, core = environment
    agent, auth = register(client, admin, budget=4)
    candidate = select_candidate(client, admin, agent["agent_id"], policy(lookup_targets=["SKU-200"]))
    altered = PolicyManifest.model_validate({"rules": []}).model_dump(mode="json")
    altered_digest = fingerprint(altered)
    with core.db.write() as connection:
        connection.execute("DROP TRIGGER policy_change_candidate_immutable")  # Simulate out-of-band corruption.
        connection.execute(
            "UPDATE policy_changes SET candidate_manifest=soc_seal(tenant_id,'policy_changes','candidate_manifest',?),candidate_digest=? WHERE change_id=?",
            (canonical_json(altered), altered_digest, candidate["change_id"]),
        )

    attempted = client.put(f"/admin/agents/{agent['agent_id']}/shadow", headers=admin, json={
        "change_id": candidate["change_id"], "candidate_digest": altered_digest,
    })
    assert attempted.status_code == 409 and attempted.json()["error"]["code"] == "POLICY_CANDIDATE_CHANGED"
    allowed = call(client, auth, agent["session_id"], "shadow-integrity-fixture").raise_for_status().json()
    assert allowed["decision"]["decision"] == "ALLOW"
    assert allowed["outcome"]["status"] == "SUCCEEDED"
    assert budget_used(client, auth, agent["session_id"]) == 1
    evaluation, = shadow_events(client, admin)
    assert evaluation["details"]["candidate_version"] == candidate["change_id"]
    assert evaluation["details"]["would_be_decision"] == "unavailable"
    assert client.get("/admin/audit/verify", headers=admin).raise_for_status().json()["status"] == "verified"


def test_shadow_evaluator_uses_server_task_and_only_appends_evidence():
    manifest = PolicyManifest.model_validate(policy()).model_dump(mode="json")
    action = ActionRequest(
        session_id="fixture-session", request_id="unit-request", kind="tool",
        name="catalog_lookup", target="SKU-100", arguments={"sku": "SKU-100"},
    )
    digest = fingerprint(manifest)
    session = {"approved_task": "unmatched-task", "policy_version": 4, "digest": digest}
    candidate = {
        "base_digest": digest, "candidate_manifest": canonical_json(manifest),
        "candidate_digest": digest, "selected_digest": digest, "change_id": "fixture-candidate",
    }
    decision = {"agent_id": "fixture-agent", "decision_id": "fixture-decision",
                "decision": "ALLOW", "reason_code": "POLICY_ALLOWED", "taint_mask": 0}
    repository = Mock(spec=["run"])
    repository.run.return_value.fetchone.return_value = candidate
    root = SimpleNamespace(events=SimpleNamespace(append=Mock()))

    assert record_evaluation(root, repository, session, action, decision) is None
    repository.run.assert_called_once_with(Statement.ACTIVE_POLICY_SHADOW, ("fixture-agent", 4))
    root.events.append.assert_called_once_with(
        repository, event_type="policy.shadow_evaluated", source="policy_shadow", actor_type="service",
        agent_id="fixture-agent", decision_id="fixture-decision", policy_version=4,
        dedup_key="shadow:fixture-decision", details={
            "kind": "tool", "action": "catalog_lookup", "effective_version": 4,
            "effective_result": "ALLOW", "effective_reason_code": "POLICY_ALLOWED",
            "candidate_version": "fixture-candidate", "would_be_decision": "would_deny", "taint": [],
        },
    )


def test_selected_shadow_and_evidence_survive_verified_wal_restore(environment, tmp_path):
    client, admin, core = environment
    agent, auth = register(client, admin, budget=5)
    candidate = select_candidate(client, admin, agent["agent_id"], policy(lookup_targets=["SKU-200"]))
    session = agent["session_id"]
    call(client, auth, session, "snapshot-original").raise_for_status()
    original, = shadow_events(client, admin)
    snapshot = tmp_path / "shadow-backup.sqlite3"
    with core.db.write() as connection:
        assert connection.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        saved = backup_database(core.db.path, snapshot)
    assert saved["verified"]

    restored_path = tmp_path / "shadow-restored.sqlite3"
    shutil.copy2(snapshot, restored_path)
    restored = verify_database(restored_path, key_provider=core.db.key_provider)
    assert restored["verified"]
    restore_app = create_app(replace(core.settings, db_path=restored_path), key_provider=core.db.key_provider)
    with TestClient(restore_app) as recovered:
        current = recovered.get("/admin/audit/verify", headers=admin).raise_for_status().json()
        assert current["status"] == "verified"
        for field in ("head_digest", "last_seq", "checked_events"):
            assert current[field] == restored[field] == saved[field]
        policy_url = f"/admin/agents/{agent['agent_id']}/policies"
        selected = recovered.get(policy_url, headers=admin).raise_for_status().json()["shadow_candidate"]
        assert selected["change_id"] == candidate["change_id"]
        assert shadow_events(recovered, admin) == [original]
        live = call(recovered, auth, session, "snapshot-restored").raise_for_status().json()
        assert live["outcome"]["status"] == "SUCCEEDED" and budget_used(recovered, auth, session) == 2
        assert len(shadow_events(recovered, admin)) == 2
        assert recovered.get("/admin/audit/verify", headers=admin).raise_for_status().json()["status"] == "verified"
    assert shadow_events(client, admin) == [original]
