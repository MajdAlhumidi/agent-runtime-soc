"""Exercise canonical parameter rules, reviewed publication, and durable quotas."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
import json
import secrets
import shutil
import sqlite3
from threading import Barrier
from time import monotonic, time

from fastapi.testclient import TestClient
import pytest
from pydantic import ValidationError
import yaml

from app import core as core_module
from app.config import Settings
from app.gateways import tools
from app.main import create_app
from app.policy_validation import ParameterPolicy, RegexPolicy, URLPolicy
from app.storage import migrations
from app.storage.sensitive_columns import SENSITIVE_COLUMNS
from scripts.backup_sqlite import backup_database
from .conftest import policy, register
from .test_gateways import call
from .test_provenance import approve, lease
from .test_sequence_policy import attach, blocked, count, tool
from .test_shadow import budget_used, select_candidate, shadow_events
from .test_storage_migrations import domain_columns, journal_identity, projected_rows, verify_audit_cli
from .test_v2_identity_governance import issue


def with_parameters(name="catalog_lookup", **constraints):
    manifest = {"schema_version": 1, **policy()}
    next(rule for rule in manifest["rules"] if rule["name"] == name)["parameter_policy"] = constraints
    return manifest


def discount_policy(maximum=10, **constraints):
    return with_parameters("discount_apply", argument_schema={"type": "object", "required": ["sku", "percentage"],
        "properties": {"sku": {"type": "string", "maxLength": 80},
                       "percentage": {"type": "integer", "minimum": 1, "maximum": maximum}},
        "additionalProperties": False}, **constraints)


def limited(max_calls, window_seconds=86_400):
    return with_parameters(rate_limit={"max_calls": max_calls, "window_seconds": window_seconds})


def file_body(manifest, format_name="yaml", **values):
    content = yaml.safe_dump(manifest) if format_name == "yaml" else json.dumps(manifest)
    return {"format": format_name, "content": content, **values}


def check_error(response, status, reason):
    assert response.status_code == status
    assert response.json()["error"] == {"code": reason, "decision": "DENY"}


def counter_values(core):
    with core.db.read() as connection:
        return [row[0] for row in connection.execute("SELECT claims FROM tool_rate_counters ORDER BY scope_key")]


@pytest.mark.parametrize("url", [
    "https://allowed.com.evil.test", "https://notallowed.com", "https://evil.test/allowed.com",
    "https://allowed.com@evil.test", "https://evil.test@allowed.com", "https://@allowed.com",
    "https://allowed.com%40evil.test", "https://allowed.com%2eevil.test", "https://allowed.com\\@evil.test",
    "https://allowed.com\x09.evil.test", " https://allowed.com", "https://ａｌｌｏｗｅｄ.com",
    "https://allowed.com:", "https://allowed.com:444", "https://[::1]allowed.com",
    "http://allowed.com", "file://allowed.com", "//allowed.com", "https://127.0.0.1",
    "https://127.1", "https://0x7f000001", "https://2130706433", "https://allowed.com/#fragment",
])
def test_strict_destination_parser_rejects_ambiguous_urls(url):
    rule = URLPolicy(hosts=["allowed.com"], include_subdomains=True)
    assert not rule.permits(url)


def test_allowed_hostname_and_ip_boundaries():
    exact = URLPolicy(hosts=["aLLoWed.COM"])
    assert exact.permits("HTTPS://ALLOWED.COM.:443/v1/items?category=studio")
    assert not exact.permits("https://sub.allowed.com/")
    descendants = URLPolicy(hosts=["allowed.com"], include_subdomains=True, ports=[443, 8443])
    assert descendants.permits("https://a.b.allowed.com:8443/")
    assert not descendants.permits("https://not-allowed.com:8443/")
    literals = URLPolicy(hosts=["127.0.0.1", "::1"], allow_ip_literals=True)
    assert literals.permits("https://127.0.0.1/")
    assert literals.permits("https://[0:0:0:0:0:0:0:1]/")
    assert not literals.permits("https://127.0.0.2/")
    with pytest.raises(ValidationError):
        URLPolicy(hosts=["127.0.0.1"])


def test_bounded_regex_engine_and_value_rules():
    with pytest.raises(ValidationError):
        RegexPolicy(allow=[r"(a)\1"])
    with pytest.raises(ValidationError):
        RegexPolicy(allow=[r"a(?=b)"])
    with pytest.raises(ValidationError):
        RegexPolicy(allow=["a" * 161])
    policy = RegexPolicy(deny=["(a+)+$"])
    start = monotonic()
    assert policy.permits("a" * 2047 + "!")
    assert monotonic() - start < 1.0
    assert not policy.permits("a" * 2049)
    parameter = ParameterPolicy(
        argument_schema={"type": "object", "properties": {"sku": {"enum": ["SKU-100", "SKU-200"]}}},
        regex={"sku": {"allow": ["^SKU-"], "deny": ["200$"]}},
        urls={"link": {"hosts": ["allowed.com"]}},
    )
    assert parameter.denial({"sku": "SKU-100", "link": "https://allowed.com"}, None) is None
    assert parameter.denial({"sku": "SKU-200", "link": "https://allowed.com"}, None) == "PARAMETER_REGEX_DENIED"
    assert parameter.denial({"sku": "SKU-100", "link": "https://allowed.com.evil.test"}, None) == "PARAMETER_URL_DENIED"
    assert parameter.denial({"sku": "SKU-999", "link": "https://allowed.com"}, None) == "PARAMETER_SCHEMA_DENIED"


@pytest.mark.parametrize("schema", [
    {"type": "object", "$ref": "https://schema.invalid/remote"},
    {"type": "object", "properties": {"sku": {"type": "string", "pattern": "(a+)+"}}},
    {"type": "object", "minimum": "not-a-number"},
    {"type": "object", "additionalProperties": {"type": "string"}},
])
def test_submitted_schema_rejects_unsupported_or_invalid_keywords(schema):
    with pytest.raises(ValidationError):
        ParameterPolicy(argument_schema=schema)


def test_canonical_approval_boundary_and_exact_counter(environment):
    client, admin, core = environment
    agent, auth = register(client, admin, agent_policy=discount_policy(rate_limit={"max_calls": 1, "window_seconds": 86400}))
    sid = agent["session_id"]
    blocked(tool(client, auth, sid, "above-limit", name="discount_apply", percentage=11, sku="SKU-100"),
            "PARAMETER_SCHEMA_DENIED")
    pending = tool(client, auth, sid, "canonical", name="discount_apply", percentage=10, sku="SKU-100")["decision"]
    assert pending["decision"] == "REQUIRE_APPROVAL" and counter_values(core) == []
    approval = approve(client, admin, pending).raise_for_status().json()
    changed = tool(client, auth, sid, "canonical", name="discount_apply", sku="SKU-100", percentage=9)
    blocked(changed, "REQUEST_CONFLICT")
    executed = tool(client, auth, sid, "canonical", name="discount_apply", sku="SKU-100", percentage=10)
    assert executed["decision"]["approval_id"] == approval["approval_id"]
    assert executed["result"]["discount_percentage"] == 10
    assert tool(client, auth, sid, "canonical", name="discount_apply", percentage=10, sku="SKU-100")["decision"]["replayed"]
    blocked(tool(client, auth, sid, "over-quota", name="discount_apply", sku="SKU-100", percentage=10), "TOOL_RATE_LIMITED")
    assert counter_values(core) == [1] and budget_used(client, auth, sid) == 3


@pytest.mark.parametrize("endpoint", ["https://allowed.com/v1/items", "https://allowed.com.evil.test/v1/items"])
def test_catalogue_dispatch_uses_the_allowed_server_destination(tmp_path, monkeypatch, endpoint):
    settings = Settings(tmp_path / "catalogue.sqlite3", secrets.token_urlsafe(32),
                        catalogue_url=endpoint, catalogue_secret_ref="env:SOC_TEST_CATALOGUE_KEY")
    calls = []

    def lookup(url, sku, credential, *, timeout):
        credential.require(scope="catalogue.read", audience=url)
        calls.append(url)
        return {"sku": sku, "title": "Studio light", "price_cents": 4000}

    monkeypatch.setenv("SOC_TEST_CATALOGUE_KEY", json.dumps({
        "token": secrets.token_urlsafe(32), "scope": "catalogue.read", "audience": endpoint, "expires_at": time() + 300,
    }))
    monkeypatch.setattr(tools, "lookup", lookup)
    with TestClient(create_app(settings)) as client:
        admin = {"Authorization": f"Bearer {settings.admin_key}"}
        manifest = {"rules": [{"kind": "tool", "name": "store_catalog_lookup", "targets": ["SKU-100"], "tasks": ["sales"],
                              "parameter_policy": {"destination": {"hosts": ["allowed.com"]}}}]}
        agent, auth = register(client, admin, agent_policy=manifest)
        result = tool(client, auth, agent["session_id"], "store-read", name="store_catalog_lookup")
        if endpoint == "https://allowed.com/v1/items":
            assert result["outcome"]["status"] == "SUCCEEDED" and calls == [endpoint]
        else:
            blocked(result, "PARAMETER_URL_DENIED")
            assert calls == []


def test_atomic_per_tool_races_rollover_and_refunds(environment, monkeypatch):
    client, admin, core = environment
    captured = core_module.now()
    monkeypatch.setattr(core_module, "now", lambda: captured)
    agent, auth = register(client, admin, agent_policy=limited(2), budget=10)
    # Conversation counters follow their own scope across leases.
    first = lease(client, admin, agent["agent_id"], "rate-race").raise_for_status().json()["session_id"]
    ready = Barrier(6)

    def submit(index):
        ready.wait(10)
        return tool(client, auth, first, f"race-{index}")

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(submit, range(6)))
    assert sum(result["outcome"] is not None for result in results) == 2
    assert all(result["decision"]["reason_code"] == "TOOL_RATE_LIMITED" for result in results if result["outcome"] is None)
    assert counter_values(core) == [2] and budget_used(client, auth, first) == 2
    next_lease = lease(client, admin, agent["agent_id"], "rate-race").raise_for_status().json()["session_id"]
    assert next_lease != first
    blocked(tool(client, auth, next_lease, "after-rollover"), "TOOL_RATE_LIMITED")
    assert counter_values(core) == [2] and budget_used(client, auth, next_lease) == 0
    assert tool(client, auth, agent["session_id"], "other-scope")["outcome"]["status"] == "SUCCEEDED"


def test_new_policy_and_windows_seed_committed_claims(environment, monkeypatch):
    client, admin, core = environment
    captured = [core_module.now()]
    monkeypatch.setattr(core_module, "now", lambda: captured[0])
    agent, auth = register(client, admin)
    sid = agent["session_id"]
    assert tool(client, auth, sid, "old-unlimited-claim")["outcome"]["status"] == "SUCCEEDED"
    client.put(f"/admin/agents/{agent['agent_id']}/policy", headers=admin, json=limited(1, 60)).raise_for_status()
    blocked(tool(client, auth, sid, "new-limit"), "TOOL_RATE_LIMITED")
    assert counter_values(core) == [] and budget_used(client, auth, sid) == 1
    captured[0] += 60
    assert tool(client, auth, sid, "new-window")["outcome"]["status"] == "SUCCEEDED"
    assert counter_values(core) == [1]
    blocked(tool(client, auth, sid, "second-new-window"), "TOOL_RATE_LIMITED")


def test_counter_commit_failure_rolls_back_audit_budget_and_approval(environment, monkeypatch, capsys):
    client, admin, core = environment
    agent, auth = register(client, admin, agent_policy=discount_policy(rate_limit={"max_calls": 1, "window_seconds": 86400}))
    sid = agent["session_id"]
    args = {"sku": "SKU-100", "percentage": 5}
    pending = tool(client, auth, sid, "claim-commit", name="discount_apply", **args)["decision"]
    approve(client, admin, pending).raise_for_status()
    before = journal_identity(core.db.verify_integrity())
    connect = sqlite3.connect

    class FailingCommit(sqlite3.Connection):
        def commit(self):
            if self.execute("SELECT 1 FROM tool_rate_counters").fetchone():
                raise sqlite3.OperationalError("Synthetic claim commit failure")
            return super().commit()

    with monkeypatch.context() as patch:
        patch.setattr(sqlite3, "connect", lambda *a, **kw: connect(*a, **kw, factory=FailingCommit))
        response = call(client, auth, sid, "claim-commit", name="discount_apply", **args)
    check_error(response, 503, "AUDIT_WRITE_FAILED")
    assert "AUDIT_OR_STORE_WRITE_FAILED" in capsys.readouterr().err
    assert counter_values(core) == [] and budget_used(client, auth, sid) == 0
    assert journal_identity(core.db.verify_integrity()) == before
    with core.db.read() as connection:
        assert connection.execute("SELECT consumed_at FROM approvals").fetchone()[0] is None
        assert connection.execute("SELECT COUNT(*) FROM mock_tool_runs").fetchone()[0] == 0
    assert tool(client, auth, sid, "claim-commit", name="discount_apply", **args)["outcome"]["status"] == "SUCCEEDED"


@pytest.mark.parametrize("candidate_window", [3600, 86400])
def test_shadow_uses_prior_claims_and_sequence_without_spending_quota(environment, monkeypatch, candidate_window):
    client, admin, core = environment
    captured = core_module.now()
    monkeypatch.setattr(core_module, "now", lambda: captured)
    agent, auth = register(client, admin, agent_policy=limited(4))
    sid = agent["session_id"]
    candidate = attach(limited(1, candidate_window), "catalog_lookup", count("claimed", at_least=3, effect="deny"))
    select_candidate(client, admin, agent["agent_id"], candidate)
    assert all(tool(client, auth, sid, f"shadow-rate-{i}")["outcome"]["status"] == "SUCCEEDED" for i in range(3))
    assert [event["details"]["would_be_decision"] for event in reversed(shadow_events(client, admin))] == [
        "would_allow", "would_deny", "would_deny",
    ]
    assert counter_values(core) == [3]


@pytest.fixture
def preview_environment(tmp_path):
    settings = Settings(tmp_path / "preview.sqlite3", secrets.token_urlsafe(32))
    app = create_app(settings)
    # Exercise the real routes without the independent detector writing during
    # the preview transaction probe.
    with closing(TestClient(app)) as client:
        yield client, {"Authorization": f"Bearer {settings.admin_key}"}, app.state.core


def test_policy_files_compare_replay_and_invalid_attempts_are_read_only(preview_environment, monkeypatch):
    client, admin, core = preview_environment
    agent, auth = register(client, admin)
    sid = agent["session_id"]
    for index, percentage in enumerate((5, 15)):
        pending = tool(client, auth, sid, f"history-{index}", name="discount_apply",
                       sku="SKU-100", percentage=percentage)["decision"]
        approve(client, admin, pending).raise_for_status()
        assert tool(client, auth, sid, f"history-{index}", name="discount_apply",
                    sku="SKU-100", percentage=percentage)["outcome"]["status"] == "SUCCEEDED"
    agent_path = f"/admin/agents/{agent['agent_id']}/policy"
    candidate = discount_policy()
    before = journal_identity(core.db.verify_integrity())

    def forbid_write():
        pytest.fail("Preview attempted a write transaction")

    with monkeypatch.context() as patch:
        patch.setattr(core.db, "write_store", forbid_write)
        results = []
        for fmt in ("json", "yaml"):
            results.append(client.post(f"{agent_path}/validate", headers=admin, json=file_body(candidate, fmt))
                           .raise_for_status().json())
        assert results[0] == results[1] and results[0]["validation"]["supported"]
        diff = client.post(f"{agent_path}/diff", headers=admin, json=file_body(candidate)).raise_for_status().json()
        assert [change["name"] for change in diff["rule_diff"]] == ["discount_apply"]
        replay = client.post(f"{agent_path}/dry-run", headers=admin, json=file_body(candidate)).raise_for_status()
        assert replay.json()["results"] == {"would_allow": 0, "would_deny": 2, "would_require_approval": 2, "unavailable": 0}
        assert "SKU-100" not in replay.text and "history-" not in replay.text
        for bad in (
            {"format": "yaml", "content": "schema_version: 1\nrules: &anchor []\nother: *anchor\n"},
            {"format": "yaml", "content": "schema_version: 1\nrules: []\nrules: []\n"},
            {"format": "json", "content": '{"schema_version":1,"rules":[],"rules":[]}'},
            {"format": "json", "content": '{"rules":[]}'},
        ):
            check_error(client.post(f"{agent_path}/dry-run", headers=admin, json=bad), 422, "POLICY_FILE_INVALID")
        check_error(client.post(f"{agent_path}/dry-run", headers=admin, json={}), 422, "INVALID_REQUEST")
        check_error(client.post(f"{agent_path}/dry-run", json=file_body(candidate)), 401, "AUTH_REQUIRED")
        canary = core.settings.admin_key
        protected = discount_policy(regex={"sku": {"deny": [canary]}})
        response = client.post(f"{agent_path}/dry-run", headers=admin, json=file_body(protected))
        check_error(response, 422, "SENSITIVE_METADATA_BLOCKED")
        assert canary not in response.text
    assert journal_identity(core.db.verify_integrity()) == before

    # Simulate unsafe legacy review evidence. Dry-run must never return it or use it as rule input.
    with core.db.write() as c:
        c.execute("UPDATE decisions SET review_json=soc_seal(tenant_id,'decisions','review_json',?) WHERE decision_id IN (SELECT decision_id FROM soc_read_decisions WHERE request_id='history-1')",
                  (json.dumps({"sku": canary, "percentage": 15}),))
    with monkeypatch.context() as patch:
        patch.setattr(core.db, "write_store", forbid_write)
        masked = client.post(f"{agent_path}/dry-run", headers=admin, json=file_body(candidate)).raise_for_status()
    assert masked.json()["results"]["unavailable"] == 2
    assert canary not in masked.text and journal_identity(core.db.verify_integrity()) == before


def review(client, auth, draft):
    return client.post(f"/admin/policy-changes/{draft['change_id']}/review", headers=auth,
                       json={"candidate_digest": draft["candidate_digest"], "verdict": "approve"})


def publish(client, auth, draft):
    return client.post(f"/admin/policy-changes/{draft['change_id']}/publish", headers=auth,
                       json={"candidate_digest": draft["candidate_digest"]})


def test_production_four_eyes_stale_publish_reviewed_rollback_and_audit(tmp_path, monkeypatch):
    admin_key = secrets.token_urlsafe(32)
    admin = {"Authorization": f"Bearer {admin_key}"}
    settings = Settings(tmp_path / "review.sqlite3", admin_key, deployment_mode="production")
    with TestClient(create_app(settings)) as setup:
        with monkeypatch.context() as environment:
            environment.setenv("SOC_ADMIN_KEY", admin_key)
            environment.delenv("SOC_DEPLOYMENT_MODE", raising=False)
            assert Settings.from_env().production
        lead, author = issue(setup, admin, "owner", "Lead")
        duplicate, author_alias = issue(setup, admin, "analyst", "Alternate-Lead-Key")
        reviewer, independent = issue(setup, admin, "analyst", "Reviewer")
        rejected = setup.post("/admin/agents", headers=admin,
            json={"name": "Fixture", "framework": "python", "policy": discount_policy()})
        check_error(rejected, 403, "REVIEWED_POLICY_REQUIRED")
        agent, auth = register(setup, admin, agent_policy={"rules": []})
    # Host enrollment, separate from the HTTP credential issuance permission.
    subjects = {lead["operator_id"]: "lead", duplicate["operator_id"]: "lead", reviewer["operator_id"]: "reviewer"}
    with TestClient(create_app(replace(settings, policy_operator_subjects=subjects))) as client:
        agent_path = f"/admin/agents/{agent['agent_id']}"
        check_error(client.put(f"{agent_path}/policy", headers=admin, json=discount_policy()),
                    403, "REVIEWED_POLICY_REQUIRED")
        check_error(client.put(f"{agent_path}/policy", headers=author, json={}), 422, "INVALID_REQUEST")
        check_error(client.put(f"{agent_path}/policy", content="x" * 262145), 413, "REQUEST_TOO_LARGE")
        check_error(client.post(f"{agent_path}/policy-drafts/file", headers=admin,
                    json=file_body(discount_policy(), expected_version=1)), 403, "POLICY_OPERATOR_SUBJECT_REQUIRED")
        drafts = [client.post(f"{agent_path}/policy-drafts/file", headers=author,
                  json=file_body(discount_policy(value), expected_version=1)).raise_for_status().json() for value in (8, 10)]
        check_error(publish(client, author, drafts[0]), 409, "POLICY_CHANGE_NOT_REVIEWED")
        check_error(review(client, author, drafts[0]), 409, "INDEPENDENT_REVIEW_REQUIRED")
        check_error(review(client, author_alias, drafts[0]), 409, "INDEPENDENT_REVIEW_REQUIRED")
        for draft in drafts:
            review(client, independent, draft).raise_for_status()
        barrier = Barrier(2)

        def competing(draft):
            barrier.wait(10)
            return publish(client, author, draft)

        with ThreadPoolExecutor(max_workers=2) as pool:
            a, b = pool.map(competing, drafts)
        assert sorted((a.status_code, b.status_code)) == [200, 409]
        check_error(a if a.status_code == 409 else b, 409, "POLICY_BASE_CHANGED")
        pending = tool(client, auth, agent["session_id"], "reviewed-v2", name="discount_apply", sku="SKU-100", percentage=5)
        assert pending["decision"]["policy_version"] == 2
        assert pending["decision"]["decision"] == "REQUIRE_APPROVAL"
        rollback = client.post(f"{agent_path}/policy-rollbacks", headers=author,
                               json={"expected_version": 2, "source_version": 1}).raise_for_status().json()
        check_error(publish(client, author, rollback), 409, "POLICY_CHANGE_NOT_REVIEWED")
        check_error(review(client, author_alias, rollback), 409, "INDEPENDENT_REVIEW_REQUIRED")
        review(client, independent, rollback).raise_for_status()
        assert publish(client, author, rollback).raise_for_status().json()["activated_version"] == 3
        blocked(tool(client, auth, agent["session_id"], "rolled-back", name="discount_apply", sku="SKU-100", percentage=5),
                "ACTION_NOT_PERMITTED")
        history = client.get(f"{agent_path}/policies", headers=author).raise_for_status().json()
        assert [version["version"] for version in history["versions"]] == [3, 2, 1]
        assert history["versions"][0]["digest"] == history["versions"][-1]["digest"]
        revoked = client.post(f"{agent_path}/policy-drafts/file", headers=author,
            json=file_body(discount_policy(), expected_version=3)).raise_for_status().json()
        review(client, independent, revoked).raise_for_status()
        client.post(f"/admin/operators/{reviewer['operator_id']}/revoke", headers=admin).raise_for_status()
        check_error(publish(client, author, revoked), 409, "POLICY_REVIEW_ACTOR_CHANGED")
        events = client.get("/admin/events", headers=admin).raise_for_status().json()
        assert {event["reason_code"] for event in events if event["event_type"] == "policy.direct_update_rejected"} == {
            "REVIEWED_POLICY_REQUIRED", "INVALID_REQUEST", "REQUEST_TOO_LARGE",
        }
        assert client.get("/admin/audit/verify", headers=admin).raise_for_status().json()["status"] == "verified"


def test_migration_0009_preserves_history_and_restores_counters(tmp_path, monkeypatch):
    settings = Settings(tmp_path / "populated.sqlite3", secrets.token_urlsafe(32))
    admin = {"Authorization": f"Bearer {settings.admin_key}"}
    captured = [core_module.now()]
    monkeypatch.setattr(core_module, "now", lambda: captured[0])
    with monkeypatch.context() as phase_23:
        phase_23.setattr(migrations, "MIGRATIONS", migrations.MIGRATIONS[:8])
        # Phase 2.3 does not set rate_scope in its claim UPDATE. Seed the
        # populated historical row through the pre-0009 equivalent statement.
        from app.storage import repository, statements
        legacy = repository._LEGACY_SQL[statements.Statement.ALLOW_DECISION].replace(",rate_scope=?8", "")
        run = repository.SQLiteRepository.run

        def pre_upgrade_run(self, statement, params=()):
            if statement == statements.Statement.ALLOW_DECISION:
                return self._connection.execute(legacy, (self._tenant, *params[:-1]))
            return run(self, statement, params)

        phase_23.setattr(repository.SQLiteRepository, "run", pre_upgrade_run)
        with closing(TestClient(create_app(settings))) as client:
            agent, auth = register(client, admin)
            sid = lease(client, admin, agent["agent_id"], "restore-rate").raise_for_status().json()["session_id"]
            assert tool(client, auth, sid, "pre-0009")["outcome"]["status"] == "SUCCEEDED"
            old_db = client.app.state.core.db
            with old_db.read() as connection:
                columns = {table: names for table, names in domain_columns(connection).items() if table != "schema_migrations"}
                historical = projected_rows(connection, columns)
    before = journal_identity(backup_database(settings.db_path, tmp_path / "before-0009.sqlite3"))
    snapshot = tmp_path / "snapshot-0009.sqlite3"
    with closing(TestClient(create_app(settings))) as client:
        core = client.app.state.core
        core.db.initialize()
        assert journal_identity(verify_audit_cli(settings.db_path)) == before
        with core.db.read() as connection:
            assert projected_rows(connection, columns) == historical
            assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
            assert [r[0] for r in connection.execute("SELECT version FROM schema_migrations WHERE version>='0009' ORDER BY version")] == [
                "0009", "0010", "0011", "0012", "0013", "0014", "0015",
            ]
            for statement in (
                "UPDATE policies SET digest='changed'",
                "DELETE FROM policies",
                "INSERT OR REPLACE INTO policies SELECT * FROM policies",
                "UPDATE decisions SET policy_version=999",
            ):
                with pytest.raises(sqlite3.IntegrityError):
                    connection.execute(statement)
            assert {"author_subject", "reviewer_subject"} <= SENSITIVE_COLUMNS["policy_changes"]
            assert "scope_key" in SENSITIVE_COLUMNS["tool_rate_counters"] and "rate_scope" in SENSITIVE_COLUMNS["decisions"]
        with core.db.read() as reader:
            reader.execute("BEGIN")
            assert reader.execute("SELECT MAX(seq) FROM events").fetchone()[0] == before[2]
            client.put(f"/admin/agents/{agent['agent_id']}/policy", headers=admin, json=limited(2)).raise_for_status()
            assert tool(client, auth, sid, "post-0009")["outcome"]["status"] == "SUCCEEDED"
            assert counter_values(core) == [2]
            assert settings.db_path.with_suffix(".sqlite3-wal").stat().st_size > 0
            expected = journal_identity(backup_database(settings.db_path, snapshot))
    restored = tmp_path / "restored-0009.sqlite3"
    shutil.copy2(snapshot, restored)
    assert journal_identity(verify_audit_cli(restored, key_dir=core.db.key_provider.directory)) == expected
    with TestClient(create_app(replace(settings, db_path=restored), key_provider=core.db.key_provider)) as client:
        new_lease = lease(client, admin, agent["agent_id"], "restore-rate").raise_for_status().json()["session_id"]
        blocked(tool(client, auth, new_lease, "after-restore"), "TOOL_RATE_LIMITED")
        assert counter_values(client.app.state.core) == [2]
