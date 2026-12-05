"""Inventory authority, deterministic scoring, and encrypted recovery evidence."""
from contextlib import closing
from dataclasses import replace
import secrets
import shutil
import sqlite3

from fastapi.testclient import TestClient
import pytest

from app.config import Settings
from app.crypto import is_envelope
from app.main import create_app
from app.risk_tiering import assess
from app.schemas import InventoryMetadata, PolicyManifest
from app.security import issue_key
from app.storage import migrations
from app.storage.sensitive_columns import SENSITIVE_COLUMNS
from scripts.backup_sqlite import backup_database
from .conftest import register
from .test_encryption_at_rest import audit, cli, journal_identity
from .test_gateways import call
from .test_mcp_registry import ALIAS, ENDPOINT, MockMCP, install, invoke, mcp_fixture, mcp_policy
from .test_policy_parameters import publish, review
from .test_v2_identity_governance import issue


LOOKUP = {"kind": "tool", "name": "catalog_lookup", "targets": ["SKU-100"], "tasks": ["sales"]}
OWNER_REF = "fixture-accountability-owner"
TEAM_REF = "fixture-accountability-team"
INVENTORY = "/admin/agent-inventory"


def inventory(client, admin):
    return client.get(INVENTORY, headers=admin).raise_for_status().json()


def entry(client, admin, agent):
    return next(row for row in inventory(client, admin)["agents"] if row["agent_id"] == agent["agent_id"])


def edit(client, admin, agent, **changes):
    current = entry(client, admin, agent)
    return client.patch(f"{INVENTORY}/{agent['agent_id']}", headers=admin,
                        json={"expected_revision": current["revision"], **changes})


def lease(client, admin, agent_id, **changes):
    return client.post("/admin/sessions", headers=admin, json={"agent_id": agent_id, "approved_task": "sales",
                       "budget_limit": 25, "external_conversation_id": "inventory-thread", **changes})


def test_risk_scoring_stable_factors_and_server_observations():
    metadata = InventoryMetadata()
    basic = PolicyManifest(rules=[LOOKUP])
    expanded = PolicyManifest(rules=[*mcp_policy()["rules"], {**LOOKUP, "delegated_scopes": ["catalogue.read"]}])
    assert assess(basic, metadata).tier == "low"
    assert assess(basic, metadata, observed_obo=True).tier == "medium"
    assert assess(basic, metadata, budget=100_000, sensitive=True, recent_containment=True).tier == "high"
    expected = assess(expanded, metadata)
    assert (expected.tier, expected.score) == ("critical", 12)
    assert dict(expected.factors) == {"outbound_egress": 5, "delegated_authority": 4, "pinned_mcp_capability": 3}
    assert assess(PolicyManifest(rules=list(reversed(expanded.rules))), metadata).evidence() == expected.evidence()
    controls = PolicyManifest(rules=[LOOKUP], risk_controls={"minimum_tier": "high"})
    assert assess(controls, metadata).tier == "high"
    assert "risk_controls" not in basic.model_dump(mode="json")


def test_capability_expansion_retiers_and_shadows_without_dispatch(environment):
    client, admin, _ = environment
    agent, auth = register(client, admin, budget=25, agent_policy={"rules": [LOOKUP]})
    assert entry(client, admin, agent)["risk"]["tier"] == "low"
    # Both versions permit the fixture lookup. The candidate's immutable floor is advisory.
    draft = client.post(f"/admin/agents/{agent['agent_id']}/policy-drafts", headers=admin,
        json={"expected_version": 1, "policy": {"rules": [LOOKUP], "risk_controls": {"minimum_tier": "critical"}}})
    candidate = draft.raise_for_status().json()
    client.put(f"/admin/agents/{agent['agent_id']}/shadow", headers=admin,
               json={key: candidate[key] for key in ("change_id", "candidate_digest")}).raise_for_status()
    assert call(client, auth, agent["session_id"], "shadow-risk").raise_for_status().json()["outcome"]["status"] == "SUCCEEDED"
    events = client.get("/admin/events", headers=admin).raise_for_status().json()
    recorded = next(event for event in events if event["event_type"] == "policy.shadow_evaluated")
    assert recorded["details"]["candidate_risk"]["tier"] == "critical"
    assert recorded["details"]["effective_result"] == "ALLOW"
    policy = {"rules": [{**LOOKUP, "delegated_scopes": ["catalogue.read"]}]}
    client.put(f"/admin/agents/{agent['agent_id']}/policy", headers=admin, json=policy).raise_for_status()
    changed = entry(client, admin, agent)
    assert changed["policy_version"] == 2 and changed["risk"]["tier"] == "medium"
    assert changed["risk"]["factors"] == [{"code": "delegated_authority", "points": 4}]


def test_agent_supplied_tier_and_owner_cannot_change_authority(environment):
    client, admin, _ = environment
    agent, auth = register(client, admin, agent_policy={"rules": [LOOKUP], "risk_controls": {"minimum_tier": "critical"}})
    request = {"session_id": agent["session_id"], "request_id": "tier-spoof", "name": "catalog_lookup",
               "arguments": {"sku": "SKU-100"}, "risk_tier": "low", "owner_ref": "agent-owner"}
    assert client.post("/v1/tools/call", headers=auth, json=request).status_code == 422
    assert client.patch(f"{INVENTORY}/{agent['agent_id']}", headers=auth,
                        json={"expected_revision": 1, "metadata": {"owner_ref": "agent-owner"}}).status_code == 401
    assert client.patch(f"{INVENTORY}/{agent['agent_id']}", headers=admin,
                        json={"expected_revision": 1, "risk_tier": "low"}).status_code == 422
    state = entry(client, admin, agent)
    assert state["risk"]["tier"] == "critical" and state["metadata"]["owner_ref"] is None


def test_production_unknown_credential_lease_and_drift_emit_triage(tmp_path):
    settings = Settings(tmp_path / "managed.sqlite3", secrets.token_urlsafe(32), deployment_mode="production",
                        mcp_endpoints={"catalog": ENDPOINT})
    with mcp_fixture(tmp_path, settings=settings) as (client, admin, mock, core):
        agent, auth = register(client, admin, budget=25, agent_policy={"rules": []})
        _, unknown, _ = issue_key()
        body = {"session_id": agent["session_id"], "request_id": "shadow-token", "name": ALIAS, "arguments": {"sku": "SKU-100"}}
        rejected = client.post("/v1/tools/call", headers={"Authorization": f"Bearer {unknown}"}, json=body)
        assert rejected.status_code == 401 and rejected.json()["error"]["decision"] == "DENY"
        assert lease(client, admin, "unknown-fixture-agent").status_code == 404
        with core.db.write() as raw:
            raw.execute("DELETE FROM agent_inventory WHERE tenant_id='default' AND agent_id=?", (agent["agent_id"],))
        assert client.post("/v1/tools/call", headers=auth, json=body).json()["error"]["code"] == "AGENT_INVENTORY_MISSING"
        assert lease(client, admin, agent["agent_id"]).json()["error"]["code"] == "AGENT_INVENTORY_MISSING"
        rows = inventory(client, admin)["signals"]
        assert {event["reason_code"] for event in rows} == {"UNKNOWN_AGENT_CREDENTIAL", "AGENT_NOT_FOUND", "AGENT_INVENTORY_MISSING"}
        assert unknown not in str(rows) and "unknown-fixture-agent" not in str(rows)
        assert mock.methods == [] and mock.invocations == []
        incidents = client.get("/admin/incidents", headers=admin).raise_for_status().json()
        assert incidents


@pytest.mark.parametrize("classification,tier", [("internal", "high"), ("restricted", "critical")])
def test_production_high_risk_publication_requires_owner_and_independent_review(tmp_path, classification, tier):
    settings = Settings(tmp_path / "review.sqlite3", secrets.token_urlsafe(32), deployment_mode="production",
                        mcp_endpoints={"catalog": ENDPOINT})
    mock = MockMCP()
    with mcp_fixture(tmp_path, settings=settings, mock=mock) as (client, admin, _, _):
        lead, owner = issue(client, admin, "owner", "Inventory-Lead")
        alias, same_subject = issue(client, admin, "analyst", "Inventory-Alias")
        independent, analyst = issue(client, admin, "analyst", "Inventory-Review")
        agent, auth = register(client, admin, budget=25, agent_policy={"rules": []})
    subjects = {lead["operator_id"]: "inventory-lead", alias["operator_id"]: "inventory-lead",
                independent["operator_id"]: "inventory-reviewer"}
    with mcp_fixture(tmp_path, settings=replace(settings, policy_operator_subjects=subjects), mock=mock) as (client, admin, _, _):
        install(client, owner, mock, reviewer=analyst)
        path = f"/admin/agents/{agent['agent_id']}"
        candidate = client.post(f"{path}/policy-drafts", headers=owner,
            json={"expected_version": 1, "policy": mcp_policy()}).raise_for_status().json()
        assert publish(client, owner, candidate).json()["error"]["code"] == "POLICY_CHANGE_NOT_REVIEWED"
        assert review(client, same_subject, candidate).json()["error"]["code"] == "INDEPENDENT_REVIEW_REQUIRED"
        review(client, analyst, candidate).raise_for_status()
        assert publish(client, owner, candidate).json()["error"]["code"] == "RISK_OWNER_REQUIRED"
        assert entry(client, admin, agent)["policy_version"] == 1 and mock.methods == []
        edit(client, owner, agent, metadata={"owner_ref": OWNER_REF, "data_sensitivity": classification}).raise_for_status()
        assert publish(client, owner, candidate).raise_for_status().json()["activated_version"] == 2
        state = entry(client, admin, agent)
        assert state["risk"]["tier"] == tier and state["reviewed_policy"] and state["mcp_servers"] == ["catalog"]
        sid = agent["session_id"]
        pending = invoke(client, auth, sid, "tier-review")["decision"]
        assert pending["reason_code"] == "RISK_TIER_APPROVAL_REQUIRED" and not mock.invocations
        client.post(f"/admin/decisions/{pending['decision_id']}/approve", headers=admin,
                    json={"action_fingerprint": pending["action_fingerprint"]}).raise_for_status()
        assert invoke(client, auth, sid, "tier-review")["outcome"]["status"] == "SUCCEEDED"
        assert len(mock.invocations) == 1


def test_suspend_retire_and_reactivate_never_reuse_old_lease(environment):
    client, admin, _ = environment
    agent, auth = register(client, admin, budget=25)
    prior = lease(client, admin, agent["agent_id"]).raise_for_status().json()["session_id"]
    stale = entry(client, admin, agent)["revision"]
    edit(client, admin, agent, lifecycle="suspended").raise_for_status()
    assert call(client, auth, prior, "paused").json()["error"]["code"] == "AGENT_SUSPENDED"
    assert lease(client, admin, agent["agent_id"], reuse_active=True).json()["error"]["code"] == "AGENT_SUSPENDED"
    assert client.patch(f"{INVENTORY}/{agent['agent_id']}", headers=admin,
                        json={"expected_revision": stale, "lifecycle": "active"}).status_code == 409
    edit(client, admin, agent, lifecycle="active").raise_for_status()
    current = lease(client, admin, agent["agent_id"], reuse_active=True).raise_for_status().json()["session_id"]
    assert current != prior
    assert call(client, auth, prior, "old-lease").raise_for_status().json()["decision"]["reason_code"] == "SESSION_NOT_ACTIVE"
    edit(client, admin, agent, lifecycle="retired").raise_for_status()
    assert call(client, auth, current, "retired").json()["error"]["code"] == "AGENT_RETIRED"
    assert lease(client, admin, agent["agent_id"]).json()["error"]["code"] == "AGENT_RETIRED"
    assert edit(client, admin, agent, lifecycle="active").status_code == 409


def test_operator_intake_is_readable_redacted_deduplicated_and_grants_no_authority(environment):
    client, admin, _ = environment
    _, viewer = issue(client, admin, "viewer", "Inventory-Viewer")
    observation = {"observation_ref": "a" * 32, "signal": "unmanaged_llm_egress"}
    path = INVENTORY + "/signals"
    assert client.post(path, headers=viewer, json=observation).status_code == 403
    first = client.post(path, headers=admin, json=observation).raise_for_status().json()
    assert client.post(path, headers=admin, json=observation).raise_for_status().json() == first
    result = inventory(client, viewer)
    assert result["agents"] == []
    event, = result["signals"]
    assert event["event_id"] == first["event_id"] and event["decision"] is None
    assert observation["observation_ref"] not in str(event)


def test_migration_0015_inventory_ciphertext_wal_restore_and_rotation(tmp_path, monkeypatch):
    source = tmp_path / "upgrade.sqlite3"
    settings = Settings(source, secrets.token_urlsafe(32))
    admin = {"Authorization": f"Bearer {settings.admin_key}"}
    with monkeypatch.context() as old:
        old.setattr(migrations, "MIGRATIONS", migrations.MIGRATIONS[:14])
        with closing(TestClient(create_app(settings))) as legacy:
            agent, auth = register(legacy, admin, budget=25)
            assert call(legacy, auth, agent["session_id"], "legacy-inventory").raise_for_status().json()["outcome"]["status"] == "SUCCEEDED"
            prior = audit(legacy, admin)
    snapshot = tmp_path / "inventory-backup.sqlite3"
    with closing(TestClient(create_app(settings))) as client:
        keys = client.app.state.core.db.key_provider
        assert audit(client, admin) == prior
        state = entry(client, admin, agent)
        assert state["largest_budget"] == 25 and state["metadata"]["owner_ref"] is None
        with closing(sqlite3.connect(source)) as reader:
            reader.execute("BEGIN")
            reader.execute("SELECT MAX(seq) FROM events").fetchone()
            metadata = {"owner_ref": OWNER_REF, "team_ref": TEAM_REF, "environment": "staging", "data_sensitivity": "restricted"}
            edit(client, admin, agent, metadata=metadata).raise_for_status()
            assert source.with_suffix(".sqlite3-wal").stat().st_size > 0
            expected = audit(client, admin)
            assert journal_identity(backup_database(source, snapshot)) == expected
            events = client.get("/admin/events", headers=admin).raise_for_status().json()
            for private in (OWNER_REF, TEAM_REF):
                assert private not in str(events)
                assert private.encode() not in source.read_bytes()
                assert private.encode() not in source.with_suffix(".sqlite3-wal").read_bytes()
    restore = tmp_path / "restored"
    restore.mkdir()
    restored = restore / "soc.sqlite3"
    shutil.copy2(snapshot, restored)
    assert journal_identity(cli("verify_audit", "--db", restored, "--key-dir", keys.directory)) == expected
    with closing(sqlite3.connect(restored)) as raw:
        sealed = {column: raw.execute(f"SELECT {column} FROM agent_inventory").fetchone()[0]
                  for column in SENSITIVE_COLUMNS["agent_inventory"]}
        assert sealed and all(is_envelope(cell) for cell in sealed.values())
    cli("rotate_data_keys", "--db", restored, "--key-dir", keys.directory, "reencrypt",
        "--to-key", "inventory-rotate", "--operation-id", "inventory-rotate-once", "--create-key")
    with closing(sqlite3.connect(restored)) as raw:
        assert raw.execute("SELECT MAX(version) FROM schema_migrations").fetchone() == ("0015",)
        assert raw.execute("PRAGMA foreign_key_check").fetchall() == []
        for column, before in sealed.items():
            after = raw.execute(f"SELECT {column} FROM agent_inventory").fetchone()[0]
            assert is_envelope(after) and before != after
    assert journal_identity(cli("verify_audit", "--db", restored, "--key-dir", keys.directory)) == expected
    with closing(TestClient(create_app(replace(settings, db_path=restored), key_provider=keys))) as client:
        assert audit(client, admin) == expected
        assert entry(client, admin, agent)["metadata"] == metadata
