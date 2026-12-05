"""Exercise bounded history through live claims, Shadow, and WAL recovery."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import secrets
import shutil
import sqlite3
from threading import Barrier
from unittest.mock import Mock

from fastapi.testclient import TestClient
import pytest
from pydantic import ValidationError

from app import events, sequence_policy
from app.config import Settings
from app.db import Database
from app.events import EventCollector
from app.main import create_app
from app.schemas import PolicyManifest
from app.sequence_policy import MAX_HISTORY_EVENTS, STEP_BITS, SequenceHistory, SequencePolicy, Step, history_scope
from app.storage import migrations
from app.storage.repository import SQLiteRepository
from app.storage.statements import Statement
from scripts.backup_sqlite import backup_database
from .conftest import action, policy, register
from .test_gateways import call
from .test_provenance import approve, chat, lease, memory, outbound_policy, provider_environment
from .test_shadow import budget_used, select_candidate, shadow_events
from .test_storage_migrations import domain_columns, journal_identity, populate_versionless, projected_rows, verify_audit_cli
from .test_v2_identity_governance import issue


def ordered(*steps, seconds=120, effect="deny"):
    return {"predicate": "ordered", "steps": list(steps), "window_seconds": seconds, "effect": effect}


def count(*steps, at_least, seconds=120, effect="deny"):
    return {**ordered(*steps, seconds=seconds, effect=effect), "predicate": "count", "at_least": at_least}


def attach(manifest, name, *predicates):
    rule = next(rule for rule in manifest["rules"] if rule["name"] == name)
    rule["sequence_policy"] = {"schema_version": 1, "predicates": list(predicates)}
    return manifest


def tool(client, auth, session, request_id, **kwargs):
    return call(client, auth, session, request_id, **kwargs).raise_for_status().json()


def blocked(result, code="SEQUENCE_POLICY_DENIED"):
    assert result["decision"]["decision"] == "DENY" and result["decision"]["reason_code"] == code
    assert result["outcome"] is None and result["result"] is None
    assert result["decision"]["cost_units"] == 0


def claims(core, decision_id):
    with core.db.read() as c:
        return c.execute("SELECT COUNT(*) FROM mock_tool_runs WHERE decision_id=?", (decision_id,)).fetchone()[0]


@pytest.mark.parametrize("change", [
    {"schema_version": 2}, {"predicates": []}, {"predicates": [ordered("claimed")] * 5},
    {"predicates": [ordered("claimed", seconds=901)]},
    {"predicates": [ordered("claimed", "claimed", "claimed", "claimed")]},
    {"predicates": [count("denied", at_least=65)]}, {"predicates": [count("failed", "failed", at_least=1)]},
    {"predicates": [ordered("claimed", effect="allow")]}, {"predicates": [ordered("agent_reported")]},
])
def test_sequence_schema_rejects_unsupported_or_unbounded_rules(change):
    legacy = PolicyManifest.model_validate(policy()).model_dump(mode="json")
    assert all("sequence_policy" not in rule for rule in legacy["rules"])
    manifest = attach(policy(), "catalog_lookup", ordered("claimed"))
    manifest["rules"][0]["sequence_policy"].update(change)
    with pytest.raises(ValidationError):
        PolicyManifest.model_validate(manifest)


def test_single_event_cannot_match_two_ordered_steps_or_count_twice(monkeypatch):
    monkeypatch.setattr(sequence_policy, "now", lambda: 100)
    repository = Mock()
    result = repository.run.return_value
    read = STEP_BITS[Step.MEMORY_READ] | STEP_BITS[Step.SENSITIVE_ACCESS]
    result.fetchall.return_value = [(7, 100, read)]
    manifest = SequencePolicy.model_validate({"predicates": [
        ordered("memory_read", "sensitive_access", effect="require_approval"),
        count("memory_read", "sensitive_access", at_least=2),
    ]})
    scope = {"agent_id": "fixture-agent", "session_id": "fixture-session", "conversation_digest": None}
    assert SequenceHistory(repository, scope).evaluate(manifest) is None

    result.fetchall.return_value = [(8, 100, read), (7, 100, read)]
    restricted = SequenceHistory(repository, scope).evaluate(manifest)
    assert restricted.decision == "DENY" and restricted.reason == "SEQUENCE_POLICY_DENIED"


def test_ordered_history_window_and_advisory_spoofing(environment, monkeypatch):
    client, admin, core = environment
    captured = [events.now()]
    monkeypatch.setattr(events, "now", lambda: captured[0])
    monkeypatch.setattr(sequence_policy, "now", lambda: captured[0])
    agent, auth = register(client, admin, agent_policy=attach(
        policy(), "catalog_lookup", ordered("catalogue_read", "memory_read", seconds=20),
    ))
    sid = agent["session_id"]
    memory(client, auth, sid, write=True, request_id="write-note")
    memory(client, auth, sid, request_id="read-before-catalogue")
    # All evidence shares a clock value. The journal sequence fixes the order.
    assert tool(client, auth, sid, "read-catalogue")["outcome"]["status"] == "SUCCEEDED"
    spoof = client.post("/v1/runtime/observe", headers=auth, json={
        "session_id": sid, "observation_id": "advisory-read", "category": "memory_read", "result": "completed",
    })
    assert spoof.raise_for_status().json()["provenance"] == "agent_reported"
    assert tool(client, auth, sid, "still-reverse-order")["result"] is not None
    memory(client, auth, sid, request_id="read-after-catalogue")
    denied = tool(client, auth, sid, "ordered-block")
    blocked(denied)
    assert claims(core, denied["decision"]["decision_id"]) == 0
    captured[0] += 20
    blocked(tool(client, auth, sid, "inclusive-window"))
    captured[0] += 1
    assert tool(client, auth, sid, "outside-window")["outcome"]["status"] == "SUCCEEDED"


def test_sensitive_read_blocks_external_dispatch_before_taint_approval(provider_environment):
    client, admin, settings, downstream = provider_environment
    manifest = attach(outbound_policy(settings.upstream_model, trifecta="require_approval"),
                      "chat_completions", ordered("sensitive_access"))
    agent, auth = register(client, admin, agent_policy=manifest)
    sid = agent["session_id"]
    memory(client, auth, sid, write=True, request_id="write-private")
    memory(client, auth, sid, request_id="read-private")
    before = budget_used(client, auth, sid)
    denied = chat(client, auth, sid, "outbound-blocked", settings.upstream_model, "Read the catalogue")
    assert denied.status_code == 403 and denied.json()["error"]["code"] == "SEQUENCE_POLICY_DENIED"
    assert downstream == [] and budget_used(client, auth, sid) == before


def test_history_survives_rotation_and_isolates_sessions_and_agents(environment):
    client, admin, core = environment
    manifest = attach(policy(), "catalog_lookup", ordered("memory_read"))
    agent, auth = register(client, admin, agent_policy=manifest)
    sibling, sibling_auth = register(client, admin, agent_policy=manifest)
    old = lease(client, admin, agent["agent_id"], "conversation-same").raise_for_status().json()["session_id"]
    memory(client, auth, old, write=True, request_id="old-write")
    memory(client, auth, old, request_id="old-read")

    isolated = (
        (auth, agent["session_id"]),
        (auth, lease(client, admin, agent["agent_id"], "conversation-different").raise_for_status().json()["session_id"]),
        (sibling_auth, lease(client, admin, sibling["agent_id"], "conversation-same").raise_for_status().json()["session_id"]),
    )
    for key, sid in isolated:
        assert tool(client, key, sid, "independent")["outcome"]["status"] == "SUCCEEDED"
    renewed = lease(client, admin, agent["agent_id"], "conversation-same").raise_for_status().json()["session_id"]
    assert renewed != old
    denied = tool(client, auth, renewed, "rotated-block")
    blocked(denied)
    assert claims(core, denied["decision"]["decision_id"]) == 0
    assert budget_used(client, auth, renewed) == 0


def test_concurrent_claims_cannot_pass_threshold_in_same_window(environment):
    client, admin, core = environment
    agent, auth = register(client, admin, budget=20, agent_policy=attach(
        policy(), "catalog_lookup", count("claimed", at_least=2),
    ))
    sid = agent["session_id"]
    assert tool(client, auth, sid, "first-claim")["outcome"]["status"] == "SUCCEEDED"
    starting = Barrier(5)

    def invoke(index):
        starting.wait(timeout=10)
        return tool(client, auth, sid, f"parallel-{index}")

    with ThreadPoolExecutor(max_workers=5) as workers:
        results = list(workers.map(invoke, range(5)))
    assert sum(result["decision"]["decision"] == "ALLOW" for result in results) == 1
    for result in results:
        if result["decision"]["decision"] == "DENY":
            blocked(result)
            assert claims(core, result["decision"]["decision_id"]) == 0
    assert budget_used(client, auth, sid) == 2


def test_counts_terminal_failures_and_denials_once(environment):
    client, admin, core = environment
    manifest = attach(policy(lookup_targets=["SKU-100", "SKU-404"]), "catalog_lookup",
                      count("denied", "failed", at_least=2))
    agent, auth = register(client, admin, agent_policy=manifest)
    sid = agent["session_id"]
    for retry in range(3):
        failure = tool(client, auth, sid, "not-in-stock", sku="SKU-404")
        assert failure["outcome"]["status"] == "FAILED"
        assert failure["decision"]["replayed"] == bool(retry)
    assert tool(client, auth, sid, "below-threshold")["outcome"]["status"] == "SUCCEEDED"
    for retry in range(3):
        denial = tool(client, auth, sid, "outside-policy-target", sku="SKU-200")
        blocked(denial, "ACTION_NOT_PERMITTED")
        assert denial["decision"]["replayed"] == bool(retry)
    denied = tool(client, auth, sid, "failure-threshold")
    blocked(denied)
    assert claims(core, denied["decision"]["decision_id"]) == 0


def discount_policy():
    manifest = attach(policy(), "discount_apply", ordered("catalogue_read", effect="require_approval"))
    manifest["rules"][1]["require_approval"] = False
    return manifest


@pytest.mark.parametrize("change_when", ["never", "before_grant", "after_grant"])
def test_sequence_approval_is_bound_to_evidence_and_single_use(environment, change_when):
    client, admin, core = environment
    agent, auth = register(client, admin, agent_policy=discount_policy())
    sid = agent["session_id"]
    tool(client, auth, sid, "review-catalogue")

    def discount():
        return tool(client, auth, sid, "sequence-discount", name="discount_apply", sku="SKU-100", percentage=5)

    pending = discount()
    decision = pending["decision"]
    assert decision["decision"] == "REQUIRE_APPROVAL" and decision["reason_code"] == "SEQUENCE_APPROVAL_REQUIRED"
    assert pending["outcome"] is None and budget_used(client, auth, sid) == 1
    if change_when == "before_grant":
        tool(client, auth, sid, "new-catalogue-evidence")
        stale = approve(client, admin, decision)
        assert stale.status_code == 409 and stale.json()["error"]["code"] == "APPROVAL_CONTEXT_CHANGED"
    else:
        approve(client, admin, decision).raise_for_status()
    if change_when == "after_grant":
        tool(client, auth, sid, "new-catalogue-evidence")
    if change_when == "never":
        with ThreadPoolExecutor(max_workers=3) as workers:
            results = list(workers.map(lambda _: discount(), range(3)))
        assert sum(not result["decision"]["replayed"] for result in results) == 1
        assert all(result["decision"]["decision"] == "ALLOW" for result in results)
        assert budget_used(client, auth, sid) == 4
        assert claims(core, decision["decision_id"]) == 1
    else:
        blocked(discount(), "SEQUENCE_CONTEXT_CHANGED")
        assert budget_used(client, auth, sid) == 2
        assert claims(core, decision["decision_id"]) == 0
    with core.db.read() as c:
        assert c.execute("SELECT COUNT(*) FROM approvals WHERE consumed_at IS NOT NULL").fetchone()[0] == (change_when == "never")


def test_new_sequence_restriction_refunds_unclaimed_reservation(environment):
    client, admin, core = environment
    manifest = attach(policy(lookup_targets=["SKU-100", "SKU-404"]), "catalog_lookup", ordered("failed"))
    agent, auth = register(client, admin, agent_policy=manifest)
    sid = agent["session_id"]
    reserved = client.post("/v1/decisions", headers=auth, json=action(sid, "before-read")).raise_for_status().json()
    assert reserved["state"] == "reserved" and budget_used(client, auth, sid) == 1
    assert tool(client, auth, sid, "reserve-failure", sku="SKU-404")["outcome"]["status"] == "FAILED"
    denied = tool(client, auth, sid, "before-read")
    blocked(denied)
    assert budget_used(client, auth, sid) == 1
    assert claims(core, reserved["decision_id"]) == 0


def test_shadow_uses_preclaim_history_and_reviewed_promotion(environment):
    client, admin, core = environment
    agent, auth = register(client, admin)
    sid = agent["session_id"]
    manifest = attach(policy(), "catalog_lookup", count("claimed", at_least=1))
    candidate = select_candidate(client, admin, agent["agent_id"], manifest)
    assert candidate["validation"]["sequence_predicates"] == 1
    for request_id in ("shadow-first-claim", "shadow-second-claim"):
        assert tool(client, auth, sid, request_id)["outcome"]["status"] == "SUCCEEDED"
    assert tool(client, auth, sid, "shadow-second-claim")["decision"]["replayed"]
    report = client.get("/admin/shadow/report?group_by=tool", headers=admin).raise_for_status().json()
    row, = report["rows"]
    assert row["would_allow"] == row["would_deny"] == 1 and row["effective_allow"] == 2

    _, analyst = issue(client, admin, "analyst")
    path = f"/admin/policy-changes/{candidate['change_id']}"
    digest = {"candidate_digest": candidate["candidate_digest"]}
    promotion = {**digest, "reason": "Reviewed sequence results from the pilot checkout"}
    assert client.post(path + "/activate", headers=admin, json=promotion).status_code == 409
    client.post(path + "/review", headers=analyst, json={**digest, "verdict": "approve"}).raise_for_status()
    assert client.post(path + "/activate", headers=analyst, json=promotion).status_code == 403
    assert client.post(path + "/activate", headers=admin, json=promotion).raise_for_status().json()["activated_version"] == 2
    denied = tool(client, auth, sid, "sequence-enforced")
    blocked(denied)
    assert claims(core, denied["decision"]["decision_id"]) == 0
    assert budget_used(client, auth, sid) == 2
    assert len(shadow_events(client, admin)) == 2


def test_sequence_reads_zero_for_stateless_and_one_for_live_plus_shadow(environment, monkeypatch):
    client, admin, _ = environment
    original = SQLiteRepository.run
    history_calls = []

    def run(repository, statement, params=()):
        if statement == Statement.SEQUENCE_HISTORY:
            history_calls.append(params)
        return original(repository, statement, params)

    monkeypatch.setattr(SQLiteRepository, "run", run)
    stateless, token = register(client, admin)
    select_candidate(client, admin, stateless["agent_id"], policy())
    tool(client, token, stateless["session_id"], "legacy-no-query")
    assert history_calls == []
    agent, auth = register(client, admin, agent_policy=attach(policy(), "catalog_lookup", ordered("memory_read")))
    select_candidate(client, admin, agent["agent_id"], attach(policy(), "catalog_lookup", ordered("failed")))
    assert tool(client, auth, agent["session_id"], "shared-query")["outcome"]["status"] == "SUCCEEDED"
    assert len(history_calls) == 1 and history_calls[0][-1] == MAX_HISTORY_EVENTS + 1
    assert tool(client, auth, agent["session_id"], "shared-query")["decision"]["replayed"]
    assert len(history_calls) == 1


def test_sequence_overflow_denies_and_uses_covering_index(environment):
    client, admin, core = environment
    agent, auth = register(client, admin, agent_policy=attach(policy(), "catalog_lookup", ordered("memory_read")))
    sid = agent["session_id"]
    with core.db.write_store() as repository:
        session = repository.run(Statement.SESSION_BY_ID, (sid,)).fetchone()
        for i in range(MAX_HISTORY_EVENTS + 1):
            EventCollector.append(repository, event_type="policy.decision", source="security_core", actor_type="agent",
                                  agent_id=agent["agent_id"], session_id=sid, decision_id=f"fixture-claim-{i}",
                                  sequence_session=session, sequence_steps=STEP_BITS[Step.CLAIMED])
    with core.db.read() as c:
        parameters = (
            "default", agent["agent_id"], history_scope(session), 0, events.now(), MAX_HISTORY_EVENTS + 1,
        )
        sql = Statement.SEQUENCE_HISTORY.value
        query = c.execute("EXPLAIN QUERY PLAN " + sql, parameters).fetchall()
        assert len(query) == 1 and "INDEX events_sequence_window" in query[0][3]
        # SQLite versions can omit "COVERING" for expression indexes. Assert
        # that all data reads use the index cursor, even with a deferred table seek.
        index_page, = c.execute("SELECT rootpage FROM sqlite_schema WHERE name='events_sequence_window'").fetchone()
        program = c.execute("EXPLAIN " + sql, parameters).fetchall()
        index_cursors = {row["p1"] for row in program if row["opcode"] == "OpenRead" and row["p2"] == index_page}
        reads = [(row["opcode"], row["p1"]) for row in program
                 if row["opcode"] in {"Column", "Rowid", "IdxRowid", "SeekRowid", "FinishSeek", "Rewind", "Next", "Prev"}]
        assert len(index_cursors) == 1 and reads and all(cursor in index_cursors for _, cursor in reads), reads
    denied = tool(client, auth, sid, "history-overflow")
    blocked(denied, "SEQUENCE_HISTORY_LIMIT")
    assert claims(core, denied["decision"]["decision_id"]) == 0
    assert budget_used(client, auth, sid) == 0


def test_history_storage_error_rolls_back_and_prevents_dispatch(environment, monkeypatch):
    client, admin, core = environment
    agent, auth = register(client, admin, agent_policy=attach(policy(), "catalog_lookup", ordered("memory_read")))
    sid = agent["session_id"]
    original = SQLiteRepository.run

    def unavailable(repository, statement, params=()):
        if statement == Statement.SEQUENCE_HISTORY:
            raise sqlite3.OperationalError("fixture history unavailable")
        return original(repository, statement, params)

    with monkeypatch.context() as fault:
        fault.setattr(SQLiteRepository, "run", unavailable)
        denied = call(client, auth, sid, "history-write-rollback")
        assert denied.status_code == 503 and denied.json()["error"]["code"] == "AUDIT_WRITE_FAILED"
    assert budget_used(client, auth, sid) == 0
    with core.db.read() as c:
        assert c.execute("SELECT COUNT(*) FROM decisions").fetchone()[0] == 0
        assert c.execute("SELECT COUNT(*) FROM mock_tool_runs").fetchone()[0] == 0
    assert tool(client, auth, sid, "history-write-rollback")["outcome"]["status"] == "SUCCEEDED"


def test_populated_0007_upgrade_and_online_wal_restore(tmp_path, monkeypatch):
    path = tmp_path / "phase-22.sqlite3"
    populate_versionless(path)
    database = Database(path)
    with monkeypatch.context() as phase_22:
        phase_22.setattr(migrations, "MIGRATIONS", migrations.MIGRATIONS[:7])
        database.initialize()
    with database.write() as c:
        c.execute("""INSERT INTO decisions(decision_id,agent_id,session_id,task_id,request_id,fingerprint,
            policy_version,kind,name,target,review_json,decision,reason_code,state,created_at,updated_at)
            VALUES('pre-upgrade-read','legacy-agent','legacy-session','legacy-task','pre-upgrade-request','fixture',
            1,'tool','catalog_lookup','SKU-100','{}','ALLOW','POLICY_ALLOWED','succeeded',?,?)""", (events.now(), events.now()))
        identity = {"agent_id": "legacy-agent", "session_id": "legacy-session", "decision_id": "pre-upgrade-read"}
        EventCollector.append(c, event_type="policy.decision", source="security_core", actor_type="agent",
                              details={"state": "claimed"}, **identity)
        EventCollector.append(c, event_type="tool.outcome", source="execution_gateway", actor_type="service",
                              details={"status": "SUCCEEDED", "release_status": "permitted"}, **identity)
        EventCollector.append(c, event_type="runtime.observation", source="runtime_sdk", actor_type="agent",
                              details={"state": "claimed"}, **identity)
    rollback = tmp_path / "rollback-0007.sqlite3"
    before = journal_identity(backup_database(path, rollback))
    with database.read() as c:
        columns = {table: names for table, names in domain_columns(c).items() if table != "schema_migrations"}
        historical_rows = projected_rows(c, columns)
    database.initialize()
    database.initialize()
    assert journal_identity(verify_audit_cli(path)) == before
    with database.read() as c:
        assert projected_rows(c, columns) == historical_rows
        assert c.execute("PRAGMA foreign_key_check").fetchall() == []
        assert c.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0] == "0014"
        assert c.execute("SELECT COUNT(*) FROM schema_migrations WHERE version='0008'").fetchone()[0] == 1
        assert [row[0] for row in c.execute("SELECT sequence_steps FROM events WHERE sequence_steps>0 ORDER BY seq")] == [1, 8]
    assert journal_identity(verify_audit_cli(rollback)) == before
    with Database(rollback).read() as c:
        assert c.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0] == "0007"
        assert "sequence_scope" not in domain_columns(c)["events"]
        assert projected_rows(c, columns) == historical_rows

    snapshot = tmp_path / "online-0008.sqlite3"
    settings = Settings(db_path=path, admin_key=secrets.token_urlsafe(32))
    admin = {"Authorization": f"Bearer {settings.admin_key}"}
    manifest = attach(policy(), "catalog_lookup", ordered("catalogue_read", seconds=900))
    with TestClient(create_app(settings)) as client, database.read() as reader:
        reader.execute("BEGIN")
        assert reader.execute("SELECT MAX(seq) FROM events").fetchone()[0] == before[2]
        updated = client.put("/admin/agents/legacy-agent/policy", headers=admin, json=manifest)
        updated.raise_for_status()
        credential = client.post("/admin/agents/legacy-agent/credentials", headers=admin, json={}).raise_for_status().json()
        assert path.with_suffix(".sqlite3-wal").stat().st_size > 0
        after = journal_identity(backup_database(path, snapshot))

    restored = tmp_path / "restored-0008.sqlite3"
    shutil.copy2(snapshot, restored)
    report = verify_audit_cli(restored, key_dir=database.key_provider.directory)
    assert report["canonical_versions"] == [0, 1] and journal_identity(report) == after
    with TestClient(create_app(replace(settings, db_path=restored), key_provider=database.key_provider)) as client:
        auth = {"Authorization": f"Bearer {credential['agent_token']}"}
        sid = lease(client, admin, "legacy-agent", "legacy-conversation").raise_for_status().json()["session_id"]
        denied = tool(client, auth, sid, "restored-history")
        blocked(denied)
        assert budget_used(client, auth, sid) == 0
        assert claims(client.app.state.core, denied["decision"]["decision_id"]) == 0
        assert client.get("/admin/audit/verify", headers=admin).raise_for_status().json()["status"] == "verified"
