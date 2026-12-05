"""Exercise a populated versionless upgrade and recovery through real storage."""
from contextlib import closing
import json
import secrets
import shutil
import sqlite3
import subprocess
import sys

from fastapi.testclient import TestClient
import pytest

from app.audit import initialize_journal, verify_journal
from app.config import Settings
from app.db import Database, SCHEMA
from app.events import EventCollector
from app.main import create_app
from app.schemas import PolicyManifest
from app.security import canonical_json, fingerprint
from app.storage import migrations
from app.storage.migrations import run_migrations
from app.storage.migrations.v0001 import migrate_session_operations
from app.storage.sensitive_columns import SENSITIVE_COLUMNS
from app.storage.statements import Statement
from scripts.backup_sqlite import backup_database, verify_database
from tests.conftest import fixture_tenant_key, policy, register


LEGACY_EVENTS = (
    (4, "legacy-register", None, 1700000100.25, "agent.registered", "legacy-agent", None, None,
     '{"event_id": "legacy-register","occurred_at":1700000100.25,"event_type":"agent.registered",'
     '"source":"registry","actor_type":"operator","agent_id":"legacy-agent","details":{"label":"Café"}}'),
    (8, "legacy-tool", "legacy-dedup", 1700000200.5, "tool.outcome", "legacy-agent", "legacy-session", "legacy-decision",
     '{"event_id":"legacy-tool","occurred_at":1700000200.5,"event_type":"tool.outcome",'
     '"source":"tools","actor_type":"service","agent_id":"legacy-agent","session_id":"legacy-session",'
     '"decision_id":"legacy-decision","details":{"status":"SUCCEEDED"}}'),
)
# Frozen with app/audit.py at d865fc0, including the original JSON whitespace.
LEGACY_DIGESTS = (
    "fd774b5e2206b193ea4cde2bb026d7255a3ed8c0dfe7dde536bd3d5e20e13d0d",
    "e7a0054bb9b4deb027fa913056ae20fbb4f962e2b8c564a742883cfe5e863212",
)
JOURNAL_FIELDS = ("head_digest", "baseline_seq", "last_seq", "checked_events")


def populate_versionless(path, *, orphan=False):
    with closing(sqlite3.connect(path)) as db:
        db.row_factory = sqlite3.Row
        assert db.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
        db.executescript(SCHEMA)
        with db:
            migrate_session_operations(db)
            manifest = PolicyManifest.model_validate(policy()).model_dump(mode="json")
            conversation = fingerprint({"agent_id": "legacy-agent", "external_conversation_id": "legacy-conversation"})
            db.execute("INSERT INTO agents VALUES('legacy-agent','Legacy catalogue','python','[]','active',1,1)")
            db.execute("INSERT INTO policies VALUES('legacy-agent',1,?,?,1)",
                       (canonical_json(manifest), fingerprint(manifest)))
            db.execute("INSERT INTO credentials VALUES('legacy-key',?,'synthetic-digest',1,4102444800,NULL)",
                       ("missing-agent" if orphan else "legacy-agent",))
            db.executemany("""INSERT INTO sessions(rowid,session_id,agent_id,task_id,approved_task,status,
                               budget_limit,budget_used,created_at,expires_at,conversation_digest)
                               VALUES(?,?,'legacy-agent',?,'sales',?,10,3,1,4102444800,?)""", [
                (16, "old-session", "old-task", "closed", conversation),
                (72, "legacy-session", "legacy-task", "active", conversation),
            ])
            db.execute("""INSERT INTO decisions VALUES('legacy-decision','legacy-agent','legacy-session','legacy-task',
                       'legacy-request','approval-binding',1,'tool','discount_apply','SKU-100','{"sku":"SKU-100"}',
                       'ALLOW','POLICY_ALLOWED','succeeded',3,'legacy-approval',2,1,2)""")
            db.execute("""INSERT INTO approvals VALUES('legacy-approval','legacy-decision','approval-binding',
                       1,'legacy-issuer',1,4102444800,2)""")
            db.executemany("INSERT INTO events VALUES(?,?,?,?,?,?,?,?,?)", LEGACY_EVENTS)
            # Preserve the AUTOINCREMENT high-water mark even when it exceeds MAX(seq).
            db.execute("UPDATE sqlite_sequence SET seq=14 WHERE name='events'")
            db.execute("""INSERT INTO outcomes VALUES('legacy-decision','legacy-request','SUCCEEDED',
                       '{"status":"SUCCEEDED"}','{"discount_percentage":5}',2)""")
            db.execute("INSERT INTO mock_catalog VALUES('SKU-100','Demo studio light',4000,5)")
            db.execute("INSERT INTO mock_catalog VALUES('SKU-200','Demo tripod',5500,0)")
            db.execute("INSERT INTO mock_tool_runs VALUES('legacy-decision','discount_apply',2)")
            db.execute("""INSERT INTO memory_entries VALUES('legacy-agent','legacy-session','demo_memory','fixture-key',
                       'synthetic value','demo_unverified','fixture-provenance',2)""")
            db.execute("INSERT INTO detector_state VALUES('review_rules',8)")
            db.execute("""INSERT INTO incidents(incident_id,group_key,agent_id,session_id,task_id,opened_at,updated_at)
                       VALUES('legacy-incident','legacy-group','legacy-agent','legacy-session','legacy-task',1,2)""")
            db.execute("INSERT INTO incident_evidence VALUES('legacy-incident','legacy-tool','fixture',15,0.5,'fixture')")
            db.execute("""INSERT INTO operator_credentials VALUES('legacy-issuer','Legacy automation','session_issuer',
                       'issuer-digest',1,4102444800,NULL)""")
            db.execute("INSERT INTO session_issuer_agents VALUES('legacy-issuer','legacy-agent')")
            db.execute("""INSERT INTO policy_changes(change_id,agent_id,base_version,base_digest,candidate_manifest,
                       candidate_digest,state,created_by,created_at)
                       VALUES('legacy-draft','legacy-agent',1,?,?,?,'draft','bootstrap',2)""",
                       (fingerprint(manifest), canonical_json(manifest), fingerprint(manifest)))
            db.execute("INSERT INTO response_policies VALUES('legacy-agent',1,1,'manual_review','bootstrap',2)")
            db.execute("""INSERT INTO response_actions VALUES('legacy-response','legacy-register','legacy-agent',
                       'legacy-session','legacy-decision',1,1,'freeze_session',2,'legacy-tool')""")
            initialize_journal(db)
            assert tuple(row["digest"] for row in db.execute("SELECT digest FROM audit_integrity ORDER BY seq")) == LEGACY_DIGESTS
            assert "schema_migrations" not in domain_columns(db)


def domain_columns(connection):
    return {row[0]: tuple(column["name"] for column in connection.execute(f"PRAGMA table_info({row[0]})"))
            for row in connection.execute("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'")}


def projected_rows(connection, domain):
    encrypted = connection.execute("SELECT 1 FROM sqlite_schema WHERE name='storage_keys'").fetchone()

    def project(table, column):
        if encrypted and column in SENSITIVE_COLUMNS.get(table, ()):
            return f"soc_open(tenant_id,'{table}','{column}',{column})"
        return column

    return {table: [tuple(row) for row in connection.execute(
        f"SELECT rowid,{','.join(project(table, column) for column in columns)} FROM {table} ORDER BY rowid")]
        for table, columns in domain.items()}


def journal_identity(report):
    assert report["status"] == "verified"
    return tuple(report[key] for key in JOURNAL_FIELDS)


def test_populated_wal_upgrade_preserves_historical_rows_and_restores(tmp_path):
    source = tmp_path / "versionless.sqlite3"
    populate_versionless(source)
    raw = Database(source)
    with raw.read() as connection:
        domain = domain_columns(connection)
        before = projected_rows(connection, domain)
        old_journal = journal_identity(verify_journal(connection))
        assert old_journal == (LEGACY_DIGESTS[-1], 8, 8, 2)
        assert all(before.values())
        backup = tmp_path / "before-upgrade.sqlite3"
        assert journal_identity(backup_database(source, backup)) == old_journal

    raw.initialize()
    with raw.read() as connection:
        assert projected_rows(connection, domain) == before
        assert journal_identity(verify_journal(connection)) == old_journal
        assert connection.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
        ledger = [tuple(row) for row in connection.execute("SELECT * FROM schema_migrations ORDER BY version")]
        assert [(row[0], row[1]) for row in ledger] == [
            ("0001", "baseline"), ("0002", "tenant_keys"), ("0003", "policy_shadowing"),
            ("0004", "credential_brokering"), ("0005", "audit_canonical_versioning"),
            ("0006", "dlp_policies"),
            ("0007", "taint_provenance"), ("0008", "sequence_history"), ("0009", "parameter_policy"), ("0010", "mcp_registry"),
            ("0011", "encryption_at_rest"), ("0012", "on_behalf_of_identity"), ("0013", "memory_security"), ("0014", "circuit_breakers"),
            ("0015", "agent_inventory"),
        ]

    raw.initialize()
    with raw.read() as connection:
        assert [tuple(row) for row in connection.execute("SELECT * FROM schema_migrations ORDER BY version")] == ledger

    rollback = tmp_path / "rollback.sqlite3"
    shutil.copy2(backup, rollback)
    assert journal_identity(verify_database(rollback)) == old_journal
    with Database(rollback).read() as connection:
        assert domain_columns(connection) == domain
        assert projected_rows(connection, domain) == before

    snapshot = tmp_path / "after-upgrade.sqlite3"
    assert journal_identity(backup_database(source, snapshot)) == old_journal
    restored = tmp_path / "restored.sqlite3"
    shutil.copy2(snapshot, restored)
    settings = Settings(db_path=restored, admin_key=secrets.token_urlsafe(32))
    admin = {"Authorization": f"Bearer {settings.admin_key}"}
    app = create_app(settings, key_provider=raw.key_provider)
    with TestClient(app) as client:
        assert client.get("/health").raise_for_status().json()["status"] == "ready"
        audit = client.get("/admin/audit/verify", headers=admin).raise_for_status().json()
        assert journal_identity(audit) == old_journal
        decision = client.get("/admin/decisions/legacy-decision/timeline", headers=admin).raise_for_status().json()
        assert decision["approvals"][0]["consumed_at"] == 2
        assert decision["outcome"]["status"] == "SUCCEEDED"
        assert decision["confirmed_mock_executions"] == 1
        reuse = client.post("/admin/sessions", headers=admin, json={
            "agent_id": "legacy-agent", "approved_task": "sales", "budget_limit": 999,
            "external_conversation_id": "legacy-conversation", "reuse_active": True,
        })
        assert reuse.status_code == 200 and reuse.json()["session_id"] == "legacy-session"
        assert reuse.json()["budget_limit"] == 10 and reuse.json()["budget_used"] == 3
        core = app.state.core
        with core.db.write_store() as repository:
            EventCollector.append(repository, event_type="session.created", source="registry", actor_type="operator")
        with core.db.read() as connection:
            assert connection.execute("SELECT MAX(seq) FROM events").fetchone()[0] == 15
        current = core.db.verify_integrity()
        assert current["status"] == "verified" and current["checked_events"] == 3
    assert journal_identity(verify_database(source)) == old_journal


def test_additive_shadow_migration_preserves_populated_tenant_store(tmp_path, monkeypatch):
    source = tmp_path / "legacy.sqlite3"
    populate_versionless(source)
    database = Database(source)
    with monkeypatch.context() as frozen:
        frozen.setattr(migrations, "MIGRATIONS", migrations.MIGRATIONS[:2])
        database.initialize()

    before = tmp_path / "before-shadow.sqlite3"
    initial_journal = journal_identity(backup_database(source, before))
    with database.read() as connection:
        domain = domain_columns(connection)
        rows = projected_rows(connection, domain)
        assert "policy_shadow_candidates" not in domain

    database.initialize()
    with database.read() as connection:
        assert journal_identity(verify_journal(connection)) == initial_journal
        assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
        latest = projected_rows(connection, domain)
        ledger = latest.pop("schema_migrations")
        assert ledger[:2] == rows.pop("schema_migrations")
        assert [row[1] for row in ledger[2:]] == [
            "0003", "0004", "0005", "0006", "0007", "0008", "0009", "0010", "0011", "0012", "0013", "0014", "0015",
        ]
        assert latest == rows
        assert connection.execute("SELECT COUNT(*) FROM policy_shadow_candidates").fetchone()[0] == 0
    assert journal_identity(verify_database(before)) == initial_journal


def test_credential_reference_migration_and_wal_restore(tmp_path, monkeypatch):
    source = tmp_path / "shadow.sqlite3"
    populate_versionless(source)
    database = Database(source)
    with monkeypatch.context() as frozen:
        frozen.setattr(migrations, "MIGRATIONS", migrations.MIGRATIONS[:3])
        database.initialize()

    # Populate the previous phase table as well as the legacy data.
    with database.write() as connection:
        connection.execute("""INSERT INTO policy_shadow_candidates
            (tenant_id, agent_id, change_id, candidate_digest, selected_at)
            SELECT tenant_id, agent_id, change_id, candidate_digest, 3
            FROM policy_changes WHERE change_id='legacy-draft'""")
    with database.read() as connection:
        domain = domain_columns(connection)
        assert "credential_references" not in domain
        before_rows = projected_rows(connection, domain)
        before_journal = journal_identity(verify_journal(connection))

    rollback = tmp_path / "before-brokering.sqlite3"
    assert journal_identity(backup_database(source, rollback)) == before_journal

    with monkeypatch.context() as upgrade:
        upgrade.setattr(migrations, "MIGRATIONS", migrations.MIGRATIONS[:4])
        database.initialize()
    with database.read() as connection:
        after_rows = projected_rows(connection, domain)
        ledger = after_rows.pop("schema_migrations")
        assert ledger[:-1] == before_rows.pop("schema_migrations")
        assert ledger[-1][1:3] == ("0004", "credential_brokering")
        assert after_rows == before_rows
        assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
        assert journal_identity(verify_journal(connection)) == before_journal

    scope = "catalogue.read"
    initial = (scope, "env", "SOC_CATALOGUE_LEASE", fingerprint("https://catalogue.invalid/item"))
    reference = (scope, "file", "/run/secrets/catalogue-lease", initial[-1])
    with database.write_store() as repository:
        assert repository.run(Statement.CREDENTIAL_REFERENCE, (scope,)).fetchone() is None
        repository.run(Statement.UPSERT_CREDENTIAL_REFERENCE, initial)
        repository.run(Statement.UPSERT_CREDENTIAL_REFERENCE, reference)
        assert tuple(repository.run(Statement.CREDENTIAL_REFERENCE, (scope,)).fetchone()) == reference

    # Hold a read snapshot while another tenant's matching reference commits to WAL.
    snapshot = tmp_path / "after-brokering.sqlite3"
    with database.read() as reader:
        assert reader.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        reader.execute("BEGIN")
        assert reader.execute("SELECT COUNT(*) FROM credential_references").fetchone()[0] == 1
        with database.write() as connection:
            connection.execute("""INSERT INTO credential_references(tenant_id, scope, provider, locator, audience_digest)
                VALUES ('second-tenant', ?, ?, ?, ?)""", initial)
        assert reader.execute("SELECT COUNT(*) FROM credential_references").fetchone()[0] == 1
        assert journal_identity(backup_database(source, snapshot)) == before_journal
    assert journal_identity(verify_database(rollback)) == before_journal

    restored_path = tmp_path / "restored-brokering.sqlite3"
    shutil.copy2(snapshot, restored_path)
    restored = Database(restored_path)
    restored.initialize()
    assert journal_identity(restored.verify_integrity()) == before_journal
    with restored.write_store() as repository:
        row = repository.run(Statement.CREDENTIAL_REFERENCE, (scope,)).fetchone()
        assert tuple(row) == reference
        assert set(row.keys()) == {"scope", "provider", "locator", "audience_digest"}
        assert repository.run(Statement.DELETE_CREDENTIAL_REFERENCE, (scope,)).rowcount == 1
        assert repository.run(Statement.CREDENTIAL_REFERENCE, (scope,)).fetchone() is None
    with restored.read() as connection:
        remaining = connection.execute("""SELECT tenant_id, scope, provider, locator, audience_digest
            FROM soc_read_credential_references""").fetchall()
        assert [tuple(row) for row in remaining] == [("second-tenant", *initial)]
        assert connection.execute("SELECT COUNT(*) FROM schema_migrations WHERE version='0004'").fetchone()[0] == 1


def verify_audit_cli(path, *, key_dir=None):
    arguments = ["--key-dir", str(key_dir)] if key_dir is not None else []
    result = subprocess.run(
        [sys.executable, "-m", "scripts.verify_audit", "--db", str(path), *arguments],
        capture_output=True, text=True, timeout=20,
    )
    assert result.returncode == 0, (result.stdout, result.stderr)
    return json.loads(result.stdout)


def test_v0004_audit_upgrade_preserves_history_and_restores_mixed_wal(tmp_path, monkeypatch):
    path = tmp_path / "phase-1.3.sqlite3"
    populate_versionless(path)
    source = Database(path)
    with monkeypatch.context() as pre_upgrade:
        pre_upgrade.setattr(migrations, "MIGRATIONS", migrations.MIGRATIONS[:4])
        source.initialize()
    with source.read() as connection:
        original_schema = domain_columns(connection)
        original_rows = projected_rows(connection, original_schema)
        old_journal = journal_identity(verify_journal(connection))
        assert connection.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert "canonical_version" not in original_schema["audit_integrity"]
        assert connection.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0] == "0004"
        rollback = tmp_path / "before-audit-upgrade.sqlite3"
        assert journal_identity(backup_database(path, rollback)) == old_journal
    assert old_journal == (LEGACY_DIGESTS[-1], 8, 8, 2)
    assert journal_identity(verify_audit_cli(rollback)) == old_journal

    upgraded_path = tmp_path / "upgrade-copy.sqlite3"
    shutil.copy2(rollback, upgraded_path)
    database = Database(upgraded_path)
    with monkeypatch.context() as audit_upgrade:
        audit_upgrade.setattr(migrations, "MIGRATIONS", migrations.MIGRATIONS[:5])
        database.initialize()
        database.initialize()
    with database.read() as connection:
        current = projected_rows(connection, original_schema)
        assert current["schema_migrations"][:-1] == original_rows["schema_migrations"]
        assert current.pop("schema_migrations")[-1][1:3] == ("0005", "audit_canonical_versioning")
        assert current == {table: rows for table, rows in original_rows.items() if table != "schema_migrations"}
        assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
        assert connection.execute("SELECT canonical_v1_start_seq FROM audit_checkpoint").fetchone()[0] == 15
    assert journal_identity(verify_audit_cli(upgraded_path)) == old_journal

    snapshot = tmp_path / "mixed-backup.sqlite3"
    with database.read() as reader:
        reader.execute("BEGIN")
        assert reader.execute("SELECT COUNT(*) FROM audit_integrity").fetchone()[0] == 2
        with database.write_store() as repository:
            EventCollector.append(repository, event_type="session.created", source="registry",
                                  actor_type="operator", details={"fixture": "mixed canonical versions"})
        assert reader.execute("SELECT COUNT(*) FROM audit_integrity").fetchone()[0] == 2
        assert upgraded_path.with_suffix(".sqlite3-wal").stat().st_size > 0
        backup = subprocess.run(
            [sys.executable, "-m", "scripts.backup_sqlite", "--db", str(upgraded_path),
             "--output", str(snapshot), "--require-journal"],
            capture_output=True, text=True, timeout=20,
        )
        assert backup.returncode == 0, (backup.stdout, backup.stderr)

    restored_path = tmp_path / "mixed-restore.sqlite3"
    shutil.copy2(snapshot, restored_path)
    mixed_journal = journal_identity(verify_audit_cli(restored_path))
    assert mixed_journal[0] != old_journal[0]
    assert mixed_journal[1:] == (8, 15, 3)
    assert journal_identity(verify_audit_cli(upgraded_path)) == mixed_journal
    with Database(restored_path).read() as connection:
        rows = [tuple(row) for row in connection.execute(
            "SELECT seq,chain_id,canonical_version,previous_digest,digest FROM audit_integrity ORDER BY seq")]
        assert [row[:3] for row in rows] == [(4, "default", 0), (8, "default", 0), (15, "default", 1)]
        assert tuple(row[-1] for row in rows[:2]) == LEGACY_DIGESTS
        assert rows[2][3:] == (LEGACY_DIGESTS[-1], mixed_journal[0])
    settings = Settings(db_path=restored_path, admin_key=secrets.token_urlsafe(32))
    with TestClient(create_app(settings)) as client:
        assert client.get("/health").raise_for_status().json()["status"] == "ready"
        admin = {"Authorization": f"Bearer {settings.admin_key}"}
        assert journal_identity(client.get("/admin/audit/verify", headers=admin).raise_for_status().json()) == mixed_journal
    assert journal_identity(verify_audit_cli(rollback)) == old_journal
    assert journal_identity(verify_audit_cli(path)) == old_journal


def test_failed_foreign_key_check_rolls_back_all_pending_versions(tmp_path):
    source = tmp_path / "versionless.sqlite3"
    populate_versionless(source, orphan=True)
    with Database(source).read() as connection:
        domain = domain_columns(connection)
        before = projected_rows(connection, domain)
        with pytest.raises(sqlite3.DatabaseError, match="MIGRATION_FOREIGN_KEY_CHECK_FAILED"):
            run_migrations(connection)
        assert not connection.in_transaction
        assert connection.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert domain_columns(connection) == domain
        assert projected_rows(connection, domain) == before
        assert journal_identity(verify_journal(connection)) == (LEGACY_DIGESTS[-1], 8, 8, 2)


def test_audit_migration_rejects_historical_damage_without_partial_upgrade(tmp_path, monkeypatch):
    path = tmp_path / "tampered-before-0005.sqlite3"
    populate_versionless(path)
    database = Database(path)
    with monkeypatch.context() as pre_upgrade:
        pre_upgrade.setattr(migrations, "MIGRATIONS", migrations.MIGRATIONS[:4])
        database.initialize()
    with database.write() as connection:
        connection.execute("UPDATE events SET payload='{}' WHERE tenant_id='default' AND seq=4")
    with database.read() as connection:
        original_schema = domain_columns(connection)
        original_rows = projected_rows(connection, original_schema)
        with pytest.raises(sqlite3.DatabaseError, match="MIGRATION_JOURNAL_VERIFICATION_FAILED"):
            run_migrations(connection)
        assert not connection.in_transaction
        assert connection.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert domain_columns(connection) == original_schema
        assert projected_rows(connection, original_schema) == original_rows
        report = verify_journal(connection)
        assert report["status"] == "failed" and report["first_inconsistent_seq"] == 4


def test_tenant_schema_constraints_and_sensitive_registry(environment):
    _, _, core = environment
    with core.db.read() as connection:
        tables = domain_columns(connection)
        assert "tenant_id" not in tables.pop("schema_migrations")
        assert len(tables) == 39 and SENSITIVE_COLUMNS.keys() <= tables.keys()
        assert {"agent_inventory", "circuit_breaker_counters", "circuit_breaker_baselines", "circuit_breaker_states"} <= tables.keys()
        for name, columns in tables.items():
            tenant = next(col for col in connection.execute(f"PRAGMA table_info({name})") if col["name"] == "tenant_id")
            assert (tenant["type"], tenant["notnull"], tenant["dflt_value"], tenant["pk"]) == ("TEXT", 1, "'default'", 1)
            for index in connection.execute(f"PRAGMA index_list({name})"):
                if index["unique"]:
                    assert connection.execute(f'PRAGMA index_info("{index["name"]}")').fetchone()["name"] == "tenant_id"
            roots = [key for key in connection.execute(f"PRAGMA foreign_key_list({name})") if key["seq"] == 0]
            assert all(root["from"] == root["to"] == "tenant_id" for root in roots)
            assert SENSITIVE_COLUMNS.get(name, frozenset()) <= set(columns)


def test_server_scope_isolated_under_colliding_keys(environment):
    client, admin, core = environment
    scope = "secondary-test-scope"
    fixture, auth = register(client, admin, budget=10)
    agent_id, session_id = fixture["agent_id"], fixture["session_id"]
    action = {"session_id": session_id, "request_id": "scope-collision", "name": "catalog_lookup",
              "arguments": {"sku": "SKU-100"}}
    original = client.post("/v1/tools/call", headers=auth, json=action).raise_for_status().json()
    decision_id = original["decision"]["decision_id"]
    with core.db.write() as connection:
        fixture_tenant_key(connection, core.db.key_provider, scope)
        for table in ("agents", "policies", "sessions", "decisions", "outcomes", "events"):
            columns = [row["name"] for row in connection.execute(f"PRAGMA table_info({table})")
                       if row["name"] != "tenant_id"]
            sealed = ",".join(f"soc_seal(?1,'{table}','{col}',{col})" if col in SENSITIVE_COLUMNS[table] else col
                              for col in columns)
            connection.execute(f"""INSERT INTO {table}(tenant_id,{','.join(columns)})
                SELECT ?1,{sealed} FROM soc_read_{table} WHERE tenant_id='default'""", (scope,))
        connection.execute("""UPDATE agents SET name=soc_seal(tenant_id,'agents','name','Secondary fixture')
                            WHERE tenant_id=?""", (scope,))
        connection.execute("UPDATE outcomes SET status='UNKNOWN' WHERE tenant_id=?", (scope,))
        fixture_tenant_key(connection, core.db.key_provider, "scope-without-agent")
        with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"):
            connection.execute("""INSERT INTO credentials(tenant_id,key_id,agent_id,secret_digest,created_at,expires_at)
                VALUES('scope-without-agent','synthetic-key',?,
                       soc_seal('scope-without-agent','credentials','secret_digest','synthetic-digest'),1,2)""", (agent_id,))

    requested_scope = {"X-SOC-Tenant": scope}
    agents = client.get("/admin/agents", headers=admin | requested_scope).raise_for_status().json()
    assert [(agent["agent_id"], agent["name"]) for agent in agents] == [(agent_id, "Fixture sales agent")]
    assert "tenant_id" not in agents[0]
    result = client.get("/admin/decisions", headers=admin | requested_scope).raise_for_status().json()
    assert [(row["decision_id"], row["outcome_status"]) for row in result] == [(decision_id, "SUCCEEDED")]
    repeated = client.post("/v1/tools/call", headers=auth | requested_scope, json=action).raise_for_status().json()
    assert repeated["decision"]["decision_id"] == decision_id and repeated["decision"]["replayed"]
    assert repeated["outcome"]["status"] == "SUCCEEDED"
    attempts_tenant = client.post("/admin/sessions", headers=admin, json={
        "agent_id": agent_id, "approved_task": "sales", "budget_limit": 5, "tenant_id": scope,
    })
    assert attempts_tenant.status_code == 422
    assert core.db.verify_integrity()["status"] == "verified"
