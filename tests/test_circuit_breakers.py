"""Policy-bound containment at claim, release, and encrypted recovery boundaries."""
from contextlib import closing
from dataclasses import replace
import secrets
import shutil
import sqlite3
import time

from fastapi.testclient import TestClient
import pytest

from app import circuit_breakers, core as security_core, response as response_policy
from app.config import Settings
from app.crypto import is_envelope
from app.main import create_app
from app.schemas import PolicyManifest
from app.storage import migrations
from app.storage.sensitive_columns import SENSITIVE_COLUMNS
from scripts.backup_sqlite import backup_database
from .conftest import policy, register
from .test_encryption_at_rest import audit, cli
from .test_shadow import select_candidate, shadow_events
from .test_storage_migrations import journal_identity


def breaker(**overrides):
    return {"id": "fixture-breaker", "detector": "loop", "scope": "tool", "action": "freeze",
            "threshold": 2, "window_seconds": 30, **overrides}


def manifest(rule, *, units=1, targets=None):
    return {**policy(cost=units, lookup_targets=targets), "circuit_breakers": [rule]}


def lookup(client, headers, sid, request_id, sku="SKU-100"):
    return client.post("/v1/tools/call", headers=headers, json={
        "session_id": sid, "request_id": request_id, "name": "catalog_lookup", "arguments": {"sku": sku},
    })


def invoke(client, headers, sid, request_id, sku="SKU-100"):
    return lookup(client, headers, sid, request_id, sku).raise_for_status().json()


def conversation(client, admin, agent, name="fixture-private-conversation"):
    return client.post("/admin/sessions", headers=admin, json={
        "agent_id": agent["agent_id"], "approved_task": "sales", "budget_limit": 200,
        "external_conversation_id": name, "reuse_active": True, "ttl_seconds": 60,
    })


def active(client, admin):
    return client.get("/admin/circuit-breakers", headers=admin).raise_for_status().json()["items"]


def release(client, admin, state, **body):
    return client.post("/admin/circuit-breakers/" + state["breaker_id"] + "/release", headers=admin, json=body)


@pytest.fixture
def clock(monkeypatch):
    stamp = [time.time()]
    for module in (circuit_breakers, security_core, response_policy):
        monkeypatch.setattr(module, "now", lambda: stamp[0])
    return stamp


def test_optional_policy_fields_preserve_manifest_and_validate_actions():
    before = PolicyManifest.model_validate(policy()).model_dump(mode="json")
    assert "circuit_breakers" not in before
    with pytest.raises(ValueError):
        PolicyManifest.model_validate(manifest(breaker(action="throttle")))
    with pytest.raises(ValueError):
        PolicyManifest.model_validate(manifest(breaker(window_seconds=301)))


def test_loop_throttle_surgical_and_expires(environment, clock):
    client, admin, _ = environment
    cfg = manifest(breaker(action="throttle", cooldown_seconds=5, tool_name="catalog_lookup"))
    agent, auth = register(client, admin, agent_policy=cfg)
    sid = agent["session_id"]
    retry = invoke(client, auth, sid, "first")
    assert retry["outcome"]["status"] == "SUCCEEDED"
    assert invoke(client, auth, sid, "first")["decision"]["replayed"]
    denied = invoke(client, auth, sid, "repeat")
    assert denied["decision"]["reason_code"] == "CIRCUIT_BREAKER_THROTTLED" and denied["result"] is None
    state, = active(client, admin)
    assert state["cooldown_until"] == clock[0] + 5
    assert state["evidence"]["observed"] == 2 and state["policy_version"] == 1
    assert state["scope"] == "tool" and state["tool_name"] == "catalog_lookup"
    other = conversation(client, admin, agent).raise_for_status().json()["session_id"]
    assert invoke(client, auth, other, "peer-lease")["outcome"]["status"] == "SUCCEEDED"
    memory = client.post("/v1/memory/read", headers=auth, json={"session_id": sid, "request_id": "other-adapter", "key": "fixture"})
    assert memory.raise_for_status().json()["decision"]["decision"] == "ALLOW"
    clock[0] += 5
    assert active(client, admin) == []
    assert invoke(client, auth, sid, "after-cooldown")["outcome"]["status"] == "SUCCEEDED"


def test_session_freeze_survives_expiry_and_audits_release(environment, clock):
    client, admin, _ = environment
    agent, auth = register(client, admin, agent_policy=manifest(breaker(scope="session")))
    sid = conversation(client, admin, agent).raise_for_status().json()["session_id"]
    assert invoke(client, auth, sid, "bound-first")["outcome"]["status"] == "SUCCEEDED"
    blocked = lookup(client, auth, sid, "bound-second")
    assert blocked.status_code == 409 and blocked.json()["error"]["code"] == "SESSION_FROZEN"
    assert invoke(client, auth, agent["session_id"], "unrelated-lease")["outcome"]["status"] == "SUCCEEDED"
    clock[0] += 61
    denied = conversation(client, admin, agent)
    assert denied.status_code == 409 and denied.json()["error"]["code"] == "SESSION_FROZEN"
    assert lookup(client, auth, sid, "expired-frozen").status_code == 409
    state, = active(client, admin)
    path = f"/admin/sessions/{sid}/state"
    omitted = client.post(path, headers=admin, json={"state": "active"})
    assert omitted.status_code == 422 and omitted.json()["error"]["code"] == "CIRCUIT_JUSTIFICATION_REQUIRED"
    reason = "Verified the retry source and corrected its scheduling"
    done = client.post(path, headers=admin, json={"state": "active", "justification": reason})
    assert done.raise_for_status().json()["status"] == "closed"
    events = client.get("/admin/events", headers=admin).raise_for_status().json()
    evidence, = [event for event in events if event["event_type"] == "circuit_breaker.released"]
    assert evidence["details"]["justification"] == reason
    assert evidence["details"]["trigger_event_id"] == state["trigger_event_id"]
    assert evidence["actor_type"] == "operator" and evidence["actor_id"]
    renewed = conversation(client, admin, agent).raise_for_status().json()
    assert renewed["session_id"] != sid


def test_cost_velocity_agent_scope_remains_bound_to_triggering_policy(environment, clock):
    client, admin, _ = environment
    cfg = manifest(breaker(detector="cost_velocity", scope="agent", threshold=7), units=3)
    agent, auth = register(client, admin, agent_policy=cfg)
    sid = agent["session_id"]
    for request in ("cost-one", "cost-two"):
        assert invoke(client, auth, sid, request)["outcome"]["status"] == "SUCCEEDED"
    blocked = invoke(client, auth, sid, "cost-three")
    assert blocked["decision"]["reason_code"] == "CIRCUIT_BREAKER_FROZEN"
    context = client.get(f"/v1/context/{sid}", headers=auth).raise_for_status().json()
    assert context["budget_used"] == 6
    peer, peer_auth = register(client, admin, name="Independent agent")
    assert invoke(client, peer_auth, peer["session_id"], "different-agent")["outcome"]["status"] == "SUCCEEDED"
    second = conversation(client, admin, agent).raise_for_status().json()["session_id"]
    client.put(f"/admin/agents/{agent['agent_id']}/policy", headers=admin, json=policy()).raise_for_status()
    assert invoke(client, auth, second, "new-policy")["decision"]["reason_code"] == "CIRCUIT_BREAKER_FROZEN"
    state, = active(client, admin)
    assert state["policy_version"] == 1 and state["evidence"]["observed"] == 9
    clock[0] += 1
    assert release(client, admin, state, justification="Verified spend is within the remediation budget").is_success
    assert invoke(client, auth, second, "released")["outcome"]["status"] == "SUCCEEDED"


def test_drift_uses_completed_historical_baseline(environment, clock):
    client, admin, _ = environment
    rule = breaker(detector="behavioral_drift", scope="agent", minimum_baseline=5, window_seconds=10)
    agent, auth = register(client, admin, agent_policy=manifest(rule))
    sid = agent["session_id"]
    assert invoke(client, auth, sid, "warmup-denial", "SKU-200")["decision"]["decision"] == "DENY"
    assert invoke(client, auth, sid, "warmup-denial-2", "SKU-200")["decision"]["decision"] == "DENY"
    assert active(client, admin) == []
    clock[0] += 80
    for i in range(8):
        assert invoke(client, auth, sid, f"baseline-{i}")["outcome"]["status"] == "SUCCEEDED"
    clock[0] += 80
    for i in range(2):
        assert invoke(client, auth, sid, f"drift-{i}", "SKU-200")["decision"]["decision"] == "DENY"
    state, = active(client, admin)
    assert state["evidence"]["observed"] == 2 and state["evidence"]["baseline_samples"] == 10
    assert state["evidence"]["baseline_bad"] == 2
    assert invoke(client, auth, sid, "after-drift")["decision"]["reason_code"] == "CIRCUIT_BREAKER_FROZEN"


def test_failure_storm_blocks_next_dispatch(environment):
    client, admin, _ = environment
    cfg = manifest(breaker(loop_match="failures"), targets=["SKU-333"])
    agent, auth = register(client, admin, agent_policy=cfg)
    for n in range(2):
        assert invoke(client, auth, agent["session_id"], f"failed-{n}", "SKU-333")["outcome"]["status"] == "FAILED"
    stopped = invoke(client, auth, agent["session_id"], "failure-storm", "SKU-333")
    assert stopped["decision"]["reason_code"] == "CIRCUIT_BREAKER_FROZEN" and stopped["outcome"] is None
    assert active(client, admin)[0]["evidence"]["observed"] == 2


def test_shadow_breaker_has_no_containment_authority(environment):
    client, admin, _ = environment
    agent, auth = register(client, admin)
    select_candidate(client, admin, agent["agent_id"], manifest(breaker()))
    for n in range(2):
        assert invoke(client, auth, agent["session_id"], f"shadow-loop-{n}")["outcome"]["status"] == "SUCCEEDED"
    evidence, = [e for e in shadow_events(client, admin) if "circuit_breaker" in e["details"]]
    assert evidence["details"]["would_be_decision"] == "would_deny"
    assert evidence["details"]["circuit_breaker"]["observed"] == 2
    assert active(client, admin) == []


def test_trigger_commit_failure_rolls_back_evidence_state_and_dispatch(tmp_path, monkeypatch, capsys):
    settings = Settings(tmp_path / "rollback.sqlite3", secrets.token_urlsafe(32))
    app = create_app(settings)
    admin = {"Authorization": f"Bearer {settings.admin_key}"}
    # Avoid the independent incident worker while comparing the audit head.
    with closing(TestClient(app)) as client:
        agent, auth = register(client, admin, agent_policy=manifest(breaker(scope="session")))
        sid = agent["session_id"]
        assert invoke(client, auth, sid, "seed")["outcome"]["status"] == "SUCCEEDED"
        before = audit(client, admin)
        connect = sqlite3.connect

        class FailedCommit(sqlite3.Connection):
            def commit(self):
                if self.execute("SELECT 1 FROM circuit_breaker_states").fetchone():
                    raise sqlite3.OperationalError("Synthetic circuit commit failure")
                return super().commit()

        with monkeypatch.context() as patch:
            patch.setattr(sqlite3, "connect", lambda *a, **kw: connect(*a, **kw, factory=FailedCommit))
            failed = lookup(client, auth, sid, "trigger")
        assert failed.status_code == 503 and failed.json()["error"]["code"] == "AUDIT_WRITE_FAILED"
        assert failed.json()["error"]["decision"] == "DENY"
        assert "AUDIT_OR_STORE_WRITE_FAILED" in capsys.readouterr().err
        assert audit(client, admin) == before and not active(client, admin)
        assert client.get(f"/v1/context/{sid}", headers=auth).json()["status"] == "active"
        assert lookup(client, auth, sid, "trigger").status_code == 409


def test_release_requires_responder_and_nonempty_bounded_justification(environment, clock):
    client, admin, _ = environment
    agent, auth = register(client, admin, agent_policy=manifest(breaker()))
    sid = agent["session_id"]
    invoke(client, auth, sid, "release-one")
    invoke(client, auth, sid, "release-two")
    state, = active(client, admin)
    for role in ("viewer", "session_issuer"):
        issuer_field = {"allowed_agent_ids": [agent["agent_id"]]} if role == "session_issuer" else {}
        operator = client.post("/admin/operators", headers=admin, json={
            "role": role, "label": "Release fixture", **issuer_field,
        }).raise_for_status().json()
        headers = {"Authorization": f"Bearer {operator['operator_token']}"}
        assert release(client, headers, state, justification="Verified").status_code == 403
    assert release(client, auth, state, justification="Verified").status_code in {401, 403}
    for body in ({}, {"justification": "   "}, {"justification": "a" * 241}):
        assert release(client, admin, state, **body).status_code == 422
    assert active(client, admin)[0]["breaker_id"] == state["breaker_id"]
    responder = client.post("/admin/operators", headers=admin, json={
        "role": "responder", "label": "Responder fixture",
    }).raise_for_status().json()
    headers = {"Authorization": f"Bearer {responder['operator_token']}"}
    assert release(client, headers, state, justification="Checked the protected tool").raise_for_status().json()["released"]
    assert active(client, admin) == []


def test_migration_0014_encrypted_wal_restore_and_key_rotation(tmp_path, monkeypatch):
    settings = Settings(tmp_path / "upgrade.sqlite3", secrets.token_urlsafe(32))
    admin = {"Authorization": f"Bearer {settings.admin_key}"}
    prior = tmp_path / "before-breakers.sqlite3"
    with monkeypatch.context() as old:
        old.setattr(migrations, "MIGRATIONS", migrations.MIGRATIONS[:13])
        with closing(TestClient(create_app(settings))) as legacy:
            agent, auth = register(legacy, admin)
            assert invoke(legacy, auth, agent["session_id"], "pre-0014")["outcome"]["status"] == "SUCCEEDED"
            before = audit(legacy, admin)
            assert journal_identity(backup_database(settings.db_path, prior)) == before

    snapshot = tmp_path / "with-breakers.sqlite3"
    with closing(TestClient(create_app(settings))) as client:
        assert audit(client, admin) == before
        keys = client.app.state.core.db.key_provider
        client.put(f"/admin/agents/{agent['agent_id']}/policy", headers=admin, json=manifest(breaker())).raise_for_status()
        sid = conversation(client, admin, agent).raise_for_status().json()["session_id"]
        with closing(sqlite3.connect(settings.db_path)) as reader:
            reader.execute("BEGIN")
            reader.execute("SELECT MAX(seq) FROM events").fetchone()
            invoke(client, auth, sid, "post-migration-first")
            invoke(client, auth, sid, "post-migration-second")
            assert settings.db_path.with_suffix(".sqlite3-wal").stat().st_size > 0
            expected = audit(client, admin)
            assert journal_identity(backup_database(settings.db_path, snapshot)) == expected

    assert journal_identity(cli("verify_audit", "--db", prior, "--key-dir", keys.directory)) == before
    isolated = tmp_path / "restore"
    isolated.mkdir()
    restored = isolated / "soc.sqlite3"
    shutil.copy2(snapshot, restored)
    for should_rotate in (False, True):
        if should_rotate:
            cli("rotate_data_keys", "--db", restored, "--key-dir", keys.directory, "reencrypt",
                "--to-key", "breaker-restore-2", "--operation-id", "breaker-rotation-2", "--create-key")
        assert journal_identity(cli("verify_audit", "--db", restored, "--key-dir", keys.directory)) == expected
        with closing(sqlite3.connect(restored)) as raw:
            assert raw.execute("SELECT MAX(version) FROM schema_migrations").fetchone() == ("0014",)
            assert raw.execute("PRAGMA foreign_key_check").fetchall() == []
            for table in ("circuit_breaker_states", "circuit_breaker_counters"):
                for column in SENSITIVE_COLUMNS[table]:
                    cells = raw.execute(f"SELECT {column} FROM {table} WHERE {column} IS NOT NULL").fetchall()
                    assert cells and all(is_envelope(cell) for cell, in cells)
    with closing(TestClient(create_app(replace(settings, db_path=restored), key_provider=keys))) as recovered:
        assert audit(recovered, admin) == expected
        assert invoke(recovered, auth, sid, "restored-block")["decision"]["reason_code"] == "CIRCUIT_BREAKER_FROZEN"
