"""Live repository encryption, legacy upgrade, and key recovery."""
from contextlib import closing
from dataclasses import replace
import json
import secrets
import shutil
import sqlite3
import subprocess
import sys

from fastapi.testclient import TestClient
import pytest

from app.audit import append_integrity, canonical_bytes_v1
from app.config import Settings
from app.crypto import DataKeys, FIELD_V1, TOKEN_START, TOKEN_BYTES, is_envelope
from app.db import Database, StoreUnavailable
from app.key_provider import KeyUnavailable, LocalKeyProvider
from app.main import create_app
from app.security import issue_key
from app.storage import migrations
from app.storage.sensitive_columns import SENSITIVE_COLUMNS_V0011
from app.storage.sqlite import insert_keys
from scripts.backup_sqlite import backup_database, verify_database
from .conftest import action, register
from .test_audit_canonical import GOLDEN_V1
from .test_mcp_registry import ENDPOINT, install, invoke, mcp_fixture, mcp_policy
from .test_policy_parameters import limited
from .test_provenance import approve, lease, memory
from .test_sequence_policy import attach, count, tool
from .test_storage_migrations import journal_identity, populate_versionless
from .test_v2_identity_governance import issue, review_and_activate


def cli(module, *args, code=0):
    result = subprocess.run([sys.executable, "-m", f"scripts.{module}", *map(str, args)],
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == code, (result.stdout, result.stderr)
    return json.loads(result.stdout)


def audit(client, admin):
    return journal_identity(client.get("/admin/audit/verify", headers=admin).raise_for_status().json())


def test_field_version_nonce_and_aad():
    keys = DataKeys.generate()
    value = "Protected fixture \N{LATIN SMALL LETTER E WITH ACUTE}"
    ciphertext = {keys.seal("default", "events", "payload", value, indexed=False) for _ in range(40)}
    assert len(ciphertext) == 40
    for envelope in ciphertext:
        assert envelope.startswith(FIELD_V1)
        assert keys.open("default", "events", "payload", envelope) == value
        for context in (
            ("secondary", "events", "payload"),
            ("default", "outcomes", "payload"),
            ("default", "events", "dedup_key"),
        ):
            with pytest.raises(KeyUnavailable, match="FIELD_AUTHENTICATION_FAILED"):
                keys.open(*context, envelope)
        changed_tag = envelope[:-1] + bytes([envelope[-1] ^ 1])
        with pytest.raises(KeyUnavailable, match="FIELD_AUTHENTICATION_FAILED"):
            keys.open("default", "events", "payload", changed_tag)


def exercise_registry(client, admin, mock):
    author, owner = issue(client, admin, "owner", "Field-Coverage-Owner")
    analyst, reviewer = issue(client, admin, "analyst", "Field-Coverage-Reviewer")
    core = client.app.state.core
    core.settings = replace(core.settings, policy_operator_subjects={
        author["operator_id"]: "field-owner", analyst["operator_id"]: "field-reviewer",
    })
    install(client, owner, mock, reviewer=reviewer)
    manifest = attach(limited(50), "discount_apply", count("claimed", at_least=1, effect="require_approval"))
    manifest["rules"].extend(mcp_policy()["rules"])
    agent, auth = register(client, admin, agent_policy=manifest)
    session = lease(client, admin, agent["agent_id"], "field-coverage-conversation").raise_for_status().json()["session_id"]
    assert tool(client, auth, session, "coverage-lookup")["outcome"]["status"] == "SUCCEEDED"
    assert invoke(client, auth, session, "coverage-mcp")["outcome"]["status"] == "SUCCEEDED"
    assert memory(client, auth, session, write=True, request_id="coverage-write")["outcome"]["status"] == "SUCCEEDED"
    assert memory(client, auth, session, request_id="coverage-read")["outcome"]["status"] == "SUCCEEDED"
    pending = client.post("/v1/decisions", headers=auth,
                          json=action(session, "coverage-approval", "discount_apply", percentage=5)).raise_for_status().json()
    assert pending["reason_code"] == "SEQUENCE_APPROVAL_REQUIRED"
    approve(client, admin, pending).raise_for_status()
    draft = client.post(f"/admin/agents/{agent['agent_id']}/policy-drafts", headers=owner,
                        json={"expected_version": 1, "policy": manifest}).raise_for_status().json()
    review_and_activate(client, owner, reviewer, draft)
    client.post("/v1/runtime/observe", headers=auth, json={
        "session_id": session, "observation_id": "field-coverage-review", "category": "input_review",
        "result": "review_requested", "byte_count": 32, "content_origin": "file",
    }).raise_for_status()
    assert client.get("/admin/incidents", headers=admin).raise_for_status().json()


def assert_ciphertext_registry(path):
    # Always use SQLite without SOC functions or a key provider for on-disk evidence.
    with closing(sqlite3.connect(path)) as raw:
        for table, columns in SENSITIVE_COLUMNS_V0011.items():
            for column in columns:
                values = raw.execute(f"SELECT {column} FROM {table} WHERE {column} IS NOT NULL").fetchall()
                assert values, f"Fixture did not exercise {table}.{column}"
                assert all(is_envelope(row[0]) for row in values), f"Unencrypted storage for {table}.{column}"
        assert raw.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0] == "0015"
        assert raw.execute("PRAGMA foreign_key_check").fetchall() == []


@pytest.mark.parametrize("legacy", [False, True], ids=["live-writes", "populated-backfill"])
def test_all_registered_fields_are_ciphertext(tmp_path, monkeypatch, legacy):
    path = tmp_path / "coverage.sqlite3"
    settings = Settings(path, secrets.token_urlsafe(32), mcp_endpoints={"catalog": ENDPOINT},
                        catalogue_url="https://store.invalid/api", catalogue_secret_ref="env:FIELD_COVERAGE_STORE")
    with monkeypatch.context() as old:
        if legacy:
            old.setattr(migrations, "MIGRATIONS", migrations.MIGRATIONS[:10])
        with mcp_fixture(tmp_path, settings=settings) as (client, admin, mock, _):
            exercise_registry(client, admin, mock)
            expected = audit(client, admin)
    if legacy:
        assert b"field-coverage-review" in path.read_bytes()
        assert journal_identity(cli("verify_audit", "--db", path)) == expected
        cli("rotate_data_keys", "--db", path, "backfill")
        assert journal_identity(cli("verify_audit", "--db", path)) == expected
        with mcp_fixture(tmp_path, settings=settings) as (client, admin, _, _):
            assert audit(client, admin) == expected
        assert b"field-coverage-review" not in path.read_bytes()
        wal = path.with_name(path.name + "-wal")
        assert not wal.exists() or b"field-coverage-review" not in wal.read_bytes()
    assert_ciphertext_registry(path)


def read_cell(path, sql):
    with closing(sqlite3.connect(path)) as connection:
        return connection.execute(sql).fetchone()[0]


def test_aad_swap_and_plaintext_writes_are_rejected(environment):
    client, admin, core = environment
    _, auth = register(client, admin)
    path = core.db.path
    with core.db.write() as connection:
        provider = core.db.key_provider
        insert_keys(connection, DataKeys.generate().wrap(provider, "fixture-tenant", "local-1"))
    with closing(sqlite3.connect(path)) as raw, raw:
        with pytest.raises(sqlite3.IntegrityError, match="FIELD_ENVELOPE_REQUIRED"):
            raw.execute("UPDATE agents SET name='forbidden plaintext'")
        # Both fields use envelopes of the same version. The recipient column is part of AAD.
        raw.execute("UPDATE credentials SET secret_digest=(SELECT name FROM agents LIMIT 1)")
    with core.db.read() as connection:
        with pytest.raises(sqlite3.OperationalError):
            connection.execute("SELECT secret_digest FROM soc_read_credentials").fetchone()
    response = client.get("/v1/tools", headers=auth, params={"session_id": "fixture"})
    assert response.status_code == 503
    assert response.json()["error"]["decision"] == "DENY"
    with core.db.read() as connection:
        envelope = read_cell(path, "SELECT name FROM agents")
        with pytest.raises(sqlite3.OperationalError):
            connection.execute("SELECT soc_open('fixture-tenant','agents','name',?)", (envelope,)).fetchone()


def test_missing_wrong_and_corrupt_wrapping_key_fail_closed(environment, tmp_path):
    _, _, core = environment
    path = core.db.path
    unavailable = tmp_path / "missing-keys"
    with pytest.raises(StoreUnavailable, match="REQUIRED_WRAPPING_KEY_MISSING"):
        Database(path, key_provider=LocalKeyProvider(unavailable)).initialize()
    assert not unavailable.exists()
    cli("verify_audit", "--db", path, "--key-dir", unavailable, code=1)
    wrong = LocalKeyProvider(tmp_path / "wrong-keys")
    wrong.provision("local-1")
    with pytest.raises(StoreUnavailable, match="WRAPPED_KEY_AUTHENTICATION_FAILED"):
        Database(path, key_provider=wrong).initialize()

    with (wrong.directory / "local-1.key").open("wb") as key:
        key.write(b"")
    assert cli("rotate_data_keys", "--db", path, "--key-dir", wrong.directory, "backfill", code=1) == {
        "status": "failed", "reason_code": "INVALID_WRAPPING_KEY_MATERIAL",
    }
    with closing(sqlite3.connect(path)) as raw, raw:
        raw.execute("UPDATE storage_keys SET wrapped=zeroblob(length(wrapped))")
    with pytest.raises(StoreUnavailable, match="INVALID_WRAPPED_KEY_FORMAT"):
        Database(path).initialize()


def test_rotation_crash_retry_and_wal_restore(environment, tmp_path):
    client, admin, core = environment
    agent, auth = register(client, admin)
    path = core.db.path
    directory = core.db.key_provider.directory
    session = agent["session_id"]
    request_id = "encrypted-wal-restore"
    with closing(sqlite3.connect(path)) as observer:
        observer.execute("BEGIN")
        observer.execute("SELECT MAX(seq) FROM events").fetchone()
        result = tool(client, auth, session, request_id)
        assert result["outcome"]["status"] == "SUCCEEDED"
        assert path.with_name(path.name + "-wal").stat().st_size > 0
        before = audit(client, admin)
        earlier = tmp_path / "before-rotation.sqlite3"
        assert journal_identity(backup_database(path, earlier)) == before

    original = read_cell(path, "SELECT request_id FROM decisions ORDER BY decision_id LIMIT 1")
    rewrap = ["--db", path, "rewrap", "--to-key", "local-2", "--operation-id", "wrap-2", "--create-key"]
    assert cli("rotate_data_keys", *rewrap)["status"] == "rotated"
    assert read_cell(path, "SELECT request_id FROM decisions ORDER BY decision_id LIMIT 1") == original
    assert audit(client, admin) == before

    # Kill an isolated process after the data rewrite and before publishing its new keys.
    crash = r"""
import os
import sys
from pathlib import Path
from app.db import Database
from app.storage import sqlite
database = Database(Path(sys.argv[1]))
database.initialize()
rewrite = sqlite.rewrite_fields
def interrupt(*args, **kwargs):
    rewrite(*args, **kwargs)
    os._exit(91)
sqlite.rewrite_fields = interrupt
with database.write() as connection:
    sqlite.rotate_keys(connection, database.key_provider, mode='reencrypt', target='local-3',
                       operation_id='encrypt-3', create_key=True)
"""
    interrupted = subprocess.run([sys.executable, "-c", crash, str(path)], capture_output=True, timeout=30)
    assert interrupted.returncode == 91, interrupted.stderr
    assert read_cell(path, "SELECT request_id FROM decisions ORDER BY decision_id LIMIT 1") == original
    assert read_cell(path, "SELECT COUNT(*) FROM storage_key_rotations") == 1
    assert journal_identity(cli("verify_audit", "--db", path)) == before

    reencrypt = ["--db", path, "reencrypt", "--to-key", "local-3", "--operation-id", "encrypt-3"]
    assert cli("rotate_data_keys", *reencrypt)["status"] == "rotated"
    current = read_cell(path, "SELECT request_id FROM decisions ORDER BY decision_id LIMIT 1")
    assert current != original and is_envelope(current)
    assert current[TOKEN_START:TOKEN_START + TOKEN_BYTES] != original[TOKEN_START:TOKEN_START + TOKEN_BYTES]
    assert cli("rotate_data_keys", *reencrypt)["status"] == "unchanged"
    assert cli("rotate_data_keys", *rewrap)["status"] == "unchanged"
    assert cli("rotate_data_keys", *reencrypt[:-1], "wrap-2", code=1)["reason_code"] == "ROTATION_OPERATION_CONFLICT"
    assert read_cell(path, "SELECT request_id FROM decisions ORDER BY decision_id LIMIT 1") == current
    assert audit(client, admin) == before
    assert tool(client, auth, session, request_id)["decision"]["replayed"]
    assert journal_identity(verify_database(earlier, key_provider=core.db.key_provider)) == before

    snapshot = tmp_path / "rotated.sqlite3"
    later = audit(client, admin)
    subprocess.run([sys.executable, "-m", "scripts.backup_sqlite", "--db", str(path),
                    "--output", str(snapshot), "--require-journal"], capture_output=True, check=True, timeout=30)
    snapshot_report = cli("backup_sqlite", "--db", snapshot, "--key-dir", directory, "--verify-only")
    assert snapshot_report["verified"] and journal_identity(snapshot_report) == later
    assert not (tmp_path / "rotated.sqlite3.keys").exists()
    restore = tmp_path / "restored.sqlite3"
    shutil.copy2(snapshot, restore)
    assert journal_identity(cli("verify_audit", "--db", restore, "--key-dir", directory)) == later
    restored_settings = Settings(restore, secrets.token_urlsafe(32))
    with TestClient(create_app(restored_settings, key_provider=LocalKeyProvider(directory))) as restored:
        restored_admin = {"Authorization": f"Bearer {restored_settings.admin_key}"}
        assert audit(restored, restored_admin) == later


def test_canary_absent_from_encrypted_wal_backup_and_export(environment, caplog, tmp_path):
    client, admin, core = environment
    agent, auth = register(client, admin)
    _, canary, _ = issue_key()
    result = client.post("/v1/memory/write", headers=auth, json={
        "session_id": agent["session_id"], "request_id": "encryption-canary", "key": "canary-note", "value": canary,
    })
    assert result.raise_for_status().json()["decision"]["decision"] == "DENY"
    snapshot = tmp_path / "canary-backup.sqlite3"
    backup_database(core.db.path, snapshot)
    assert canary not in result.text + caplog.text + client.get("/admin/export.ndjson", headers=admin).text
    for path in (core.db.path, core.db.path.with_name(core.db.path.name + "-wal"), snapshot):
        assert not path.exists() or canary.encode() not in path.read_bytes()


def test_frozen_v1_journal_verifies_before_backfill_after_and_across_rotation(tmp_path, monkeypatch):
    path = tmp_path / "golden.sqlite3"
    populate_versionless(path)
    fixture = json.loads(GOLDEN_V1.read_text(encoding="utf-8"))
    samples = fixture["records"]
    expected = (samples[-1]["digest"], 8, 16, 4)
    settings = Settings(path, secrets.token_urlsafe(32))
    admin = {"Authorization": f"Bearer {settings.admin_key}"}
    with monkeypatch.context() as old:
        old.setattr(migrations, "MIGRATIONS", migrations.MIGRATIONS[:10])
        legacy = Database(path)
        legacy.initialize()
        with legacy.write() as connection:
            for sample in samples:
                record = sample["row"]
                columns = ",".join(record)
                values = ",".join("?" for _ in record)
                connection.execute(f"INSERT INTO events({columns}) VALUES({values})", tuple(record.values()))
                append_integrity(connection, record["event_id"])
        assert journal_identity(cli("verify_audit", "--db", path)) == expected
        with TestClient(create_app(settings)) as client:
            assert audit(client, admin) == expected

    cli("rotate_data_keys", "--db", path, "backfill")
    with TestClient(create_app(settings)) as client:
        assert audit(client, admin) == expected
        assert journal_identity(cli("verify_audit", "--db", path)) == expected
        cli("rotate_data_keys", "--db", path, "reencrypt", "--to-key", "golden-v2",
            "--operation-id", "golden-rotation", "--create-key")
        core = client.app.state.core
        with core.db.read() as connection:
            for sample in samples:
                record = connection.execute("SELECT * FROM soc_read_events WHERE event_id=?",
                                            (sample["row"]["event_id"],)).fetchone()
                assert canonical_bytes_v1(record, sample["previous_digest"], "default") == sample["canonical"].encode("utf-8")
        assert audit(client, admin) == expected
        assert journal_identity(cli("verify_audit", "--db", path)) == expected


def test_injected_provider_unwrap_is_cached_and_refreshed_after_rotation(tmp_path):
    local = LocalKeyProvider(tmp_path / "custody")
    local.provision("provider-1")
    local.provision("provider-2")

    class Provider:
        def __init__(self):
            self.unwraps = []

        def wrap(self, key_id, material, *, aad):
            return local.wrap(key_id, material, aad=aad)

        def unwrap(self, key_id, wrapped, *, aad):
            self.unwraps.append(key_id)
            return local.unwrap(key_id, wrapped, aad=aad)

    provider = Provider()
    settings = Settings(tmp_path / "provider-cache.sqlite3", secrets.token_urlsafe(32), data_key_id="provider-1")
    admin = {"Authorization": f"Bearer {settings.admin_key}"}
    with TestClient(create_app(settings, key_provider=provider)) as client:
        author, auth = register(client, admin)
        baseline = list(provider.unwraps)
        assert baseline and set(baseline) == {"provider-1"}
        for index in range(3):
            assert tool(client, auth, author["session_id"], f"cached-{index}")["outcome"]["status"] == "SUCCEEDED"
        assert provider.unwraps == baseline
        cli("rotate_data_keys", "--db", settings.db_path, "--key-dir", local.directory, "rewrap",
            "--to-key", "provider-2", "--operation-id", "cache-refresh")
        assert tool(client, auth, author["session_id"], "refreshed")["outcome"]["status"] == "SUCCEEDED"
        assert provider.unwraps == [*baseline, "provider-2"]


def test_committed_backfill_resumes_cleanup_before_serving(tmp_path, monkeypatch):
    path = tmp_path / "interrupted-backfill.sqlite3"
    populate_versionless(path)
    old_head = journal_identity(cli("verify_audit", "--db", path))

    def interrupted(_connection):
        raise KeyUnavailable("PLAINTEXT_WAL_CLEANUP_PENDING")

    with monkeypatch.context() as patch:
        patch.setattr("app.db.cleanup_backfill", interrupted)
        with pytest.raises(StoreUnavailable, match="PLAINTEXT_WAL_CLEANUP_PENDING"):
            Database(path).initialize()
    assert read_cell(path, "SELECT MAX(version) FROM schema_migrations") == "0015"
    assert read_cell(path, "SELECT cleanup_pending FROM storage_keys") == 1
    assert cli("verify_audit", "--db", path, code=1)["status"] == "failed"
    cli("rotate_data_keys", "--db", path, "backfill")
    assert read_cell(path, "SELECT cleanup_pending FROM storage_keys") == 0
    assert journal_identity(cli("verify_audit", "--db", path)) == old_head
