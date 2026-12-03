"""Verify DLP policy versioning, scoped administration, and WAL recovery."""

import json
from pathlib import Path
import secrets
import shutil
import sqlite3
import subprocess
import sys

from fastapi.testclient import TestClient

from app.config import Settings
from app.db import Database
from app.dlp import DEFAULT_ACTIONS
from app.dlp_policy import current_policy
from app.events import EventCollector
from app.main import create_app
from app.security import canonical_json
from app.storage import migrations
from scripts.backup_sqlite import backup_database
from .conftest import action, register
from .test_storage_migrations import journal_identity, populate_versionless, verify_audit_cli


POLICY_URL = "/admin/dlp-policy"
ROOT = Path(__file__).resolve().parents[1]


def test_dlp_policy_wal_upgrade_and_restore(tmp_path, monkeypatch):
    live = tmp_path / "pre-dlp.sqlite3"
    populate_versionless(live)
    database = Database(live)
    with monkeypatch.context() as previous:
        previous.setattr(migrations, "MIGRATIONS", migrations.MIGRATIONS[:5])
        database.initialize()
    with database.write_store() as c:
        EventCollector.append(c, event_type="session.created", source="registry", actor_type="service")

    rollback = tmp_path / "rollback.sqlite3"
    history = journal_identity(backup_database(live, rollback))
    before = verify_audit_cli(rollback)
    assert journal_identity(before) == history
    assert before["canonical_versions"] == [0, 1]
    with database.read() as connection:
        assert connection.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0] == "0005"

    with monkeypatch.context() as dlp_release:
        dlp_release.setattr(migrations, "MIGRATIONS", migrations.MIGRATIONS[:6])
        database.initialize()
        database.initialize()
    assert journal_identity(verify_audit_cli(live)) == history
    with database.read() as connection:
        assert connection.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0] == "0006"
        assert connection.execute("SELECT COUNT(*) FROM schema_migrations WHERE version='0006'").fetchone()[0] == 1
        assert connection.execute("SELECT dlp_version FROM decisions").fetchone()[0] == 0
        assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
    with database.read_store() as c:
        assert current_policy(c).public() == {"version": 1, "actions": DEFAULT_ACTIONS}

    settings = Settings(db_path=live, admin_key=secrets.token_urlsafe(32))
    admin = {"Authorization": f"Bearer {settings.admin_key}"}
    snapshot = tmp_path / "post-dlp.sqlite3"
    with TestClient(create_app(settings)) as client, database.read() as original_reader:
        original_reader.execute("BEGIN")
        assert original_reader.execute("SELECT COUNT(*) FROM dlp_policies").fetchone()[0] == 1
        updated = client.put(POLICY_URL, headers=admin, json={
            "expected_version": 1, "actions": {**DEFAULT_ACTIONS, "email": "block"},
        }).raise_for_status().json()
        assert updated["version"] == 2
        assert original_reader.execute("SELECT COUNT(*) FROM dlp_policies").fetchone()[0] == 1
        assert live.with_suffix(".sqlite3-wal").stat().st_size > 0
        result = subprocess.run(
            [sys.executable, "-m", "scripts.backup_sqlite", "--db", str(live),
             "--output", str(snapshot), "--require-journal"],
            cwd=ROOT, capture_output=True, text=True, timeout=20,
        )
        assert result.returncode == 0, (result.stdout, result.stderr)
        live_report = client.get("/admin/audit/verify", headers=admin).raise_for_status().json()

    restored = tmp_path / "restored.sqlite3"
    shutil.copy2(snapshot, restored)
    assert journal_identity(verify_audit_cli(restored, key_dir=client.app.state.core.db.key_provider.directory)) == journal_identity(live_report)
    with Database(restored, key_provider=client.app.state.core.db.key_provider).read_store() as c:
        assert current_policy(c).public() == updated
    with Database(rollback).read() as connection:
        assert connection.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0] == "0005"
    assert journal_identity(verify_audit_cli(rollback)) == history


def test_dlp_policy_admin_scope_cas_and_closed_actions(environment):
    client, admin, core = environment
    initial = client.get(POLICY_URL, headers=admin).raise_for_status().json()
    assert initial == {"version": 1, "actions": DEFAULT_ACTIONS}
    viewer = client.post("/admin/operators", headers=admin, json={
        "role": "viewer", "label": "dlp-audit-reader",
    }).raise_for_status().json()
    viewer_headers = {"Authorization": f"Bearer {viewer['operator_token']}"}
    change = {"expected_version": 1, "actions": {**DEFAULT_ACTIONS, "phone": "require_approval"}}
    assert client.get(POLICY_URL, headers=viewer_headers).raise_for_status().json() == initial
    assert client.put(POLICY_URL, headers=viewer_headers, json=change).status_code == 403
    unexpected = {**change, "actions": {**change["actions"], "soc_credential": "mask"}}
    assert client.put(POLICY_URL, headers=admin, json=unexpected).status_code == 422
    invalid = {**change, "actions": {**change["actions"], "phone": "permit"}}
    assert client.put(POLICY_URL, headers=admin, json=invalid).status_code == 422
    expected = {"version": 2, "actions": change["actions"]}
    spoofed_tenant_headers = {**admin, "X-SOC-Tenant": "different-tenant"}
    assert client.put(POLICY_URL, headers=spoofed_tenant_headers, json=change).raise_for_status().json() == expected
    stale = client.put(POLICY_URL, headers=admin, json=change)
    assert stale.status_code == 409 and stale.json()["error"]["code"] == "DLP_POLICY_VERSION_CONFLICT"
    noop = {**change, "expected_version": 2}
    assert client.put(POLICY_URL, headers=admin, json=noop).raise_for_status().json() == expected
    with core.db.read() as connection:
        rows = connection.execute("SELECT tenant_id,version FROM dlp_policies ORDER BY version").fetchall()
        assert [tuple(row) for row in rows] == [("default", 1), ("default", 2)]
        evidence, = connection.execute("SELECT payload FROM soc_read_events WHERE event_type='data.dlp_policy_changed'")
        assert json.loads(evidence["payload"])["details"] == {
            "previous_version": 1, "version": 2, "changed_classes": ["phone"],
        }


def test_dlp_policy_invalid_persisted_actions_fail_closed(environment):
    client, admin, core = environment
    with core.db.write() as c:
        altered = canonical_json({**DEFAULT_ACTIONS, "email": "block"})
        c.execute("UPDATE dlp_policies SET actions=? WHERE tenant_id='default'", (altered,))
    response = client.get(POLICY_URL, headers=admin)
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "DLP_POLICY_UNAVAILABLE"


def test_pending_approval_queue_uses_current_dlp_version(environment):
    client, admin, _ = environment
    agent, auth = register(client, admin)
    pending_url = "/admin/approvals/pending"
    pending = client.post("/v1/decisions", headers=auth, json=action(
        agent["session_id"], "old-dlp-approval", name="discount_apply", percentage=5,
    )).raise_for_status().json()
    assert pending["decision"] == "REQUIRE_APPROVAL"
    assert [row["decision_id"] for row in client.get(pending_url, headers=admin).json()] == [pending["decision_id"]]
    client.put(POLICY_URL, headers=admin, json={
        "expected_version": 1, "actions": {**DEFAULT_ACTIONS, "phone": "block"},
    }).raise_for_status()
    assert client.get(pending_url, headers=admin).raise_for_status().json() == []
    stale = client.post(f"/admin/decisions/{pending['decision_id']}/approve", headers=admin, json={
        "action_fingerprint": pending["action_fingerprint"],
    })
    assert stale.status_code == 409
    assert stale.json()["error"]["code"] == "APPROVAL_CONTEXT_CHANGED"


def test_dlp_policy_update_rolls_back_if_auditing_fails(environment, monkeypatch):
    client, admin, core = environment
    initial = client.get(POLICY_URL, headers=admin).raise_for_status().json()
    original_append = core.events.append

    def fail_policy_audit(c, **event):
        if event["event_type"] == "data.dlp_policy_changed":
            raise sqlite3.OperationalError("synthetic audit write failure")
        return original_append(c, **event)

    monkeypatch.setattr(core.events, "append", fail_policy_audit)
    response = client.put(POLICY_URL, headers=admin, json={
        "expected_version": 1, "actions": {**DEFAULT_ACTIONS, "email": "block"},
    })
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "AUDIT_WRITE_FAILED"
    assert client.get(POLICY_URL, headers=admin).raise_for_status().json() == initial
    with core.db.read() as c:
        assert c.execute("SELECT COUNT(*) FROM dlp_policies WHERE tenant_id='default'").fetchone()[0] == 1
