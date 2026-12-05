"""Exercise delegated leases with two synthetic users and local or mocked tools."""
from contextlib import closing
from dataclasses import replace
import secrets
import shutil
import sqlite3
import time

from fastapi.testclient import TestClient
import httpx
import pytest

from app.config import Settings
from app.crypto import is_envelope
from app.delegation import intersect_scopes
from app.gateways import catalogue
from app.main import create_app
from app.storage import migrations
from app.storage.sensitive_columns import SENSITIVE_COLUMNS
from scripts.backup_sqlite import backup_database, verify_database
from .conftest import policy, register
from .test_credential_broker import ITEM, STORE_ENV, STORE_TOOL, STORE_URL, lease_environment, mock_upstream
from .test_encryption_at_rest import audit, cli
from .test_session_issuance import issuer
from .test_storage_migrations import journal_identity


ALICE = "fixture-private-subject-a27"
BOB = "fixture-private-subject-b27"
READ = "catalogue.read"
DISCOUNT = "catalogue.discount"


def access(subject, *scopes):
    return {"end_user_id": subject, "scopes": scopes}


def settings_for_delegation(path):
    resources = {
        "catalog_lookup:SKU-100": access(ALICE, READ),
        "catalog_lookup:SKU-200": access(BOB, READ),
        "discount_apply:SKU-100": access(ALICE, DISCOUNT),
        "discount_apply:SKU-200": access(BOB, DISCOUNT),
        f"{STORE_TOOL}:SKU-100": access(ALICE, READ),
        f"{STORE_TOOL}:SKU-200": access(BOB, READ),
    }
    return Settings(path, secrets.token_urlsafe(32), catalogue_url=STORE_URL,
                    catalogue_secret_ref=f"env:{STORE_ENV}", delegation_resources=resources)


def manifest(*, read_scopes=(READ,), store=True, approve_discount=True):
    rules = [
        {"kind": "tool", "name": "catalog_lookup", "targets": ["SKU-100", "SKU-200"], "tasks": ["sales"],
         "delegated_scopes": read_scopes},
        {"kind": "tool", "name": "discount_apply", "targets": ["SKU-100", "SKU-200"], "tasks": ["sales"],
         "delegated_scopes": [DISCOUNT], "require_approval": approve_discount},
    ]
    if store:
        rules.append({"kind": "tool", "name": STORE_TOOL, "targets": ["SKU-100", "SKU-200"], "tasks": ["sales"],
                      "delegated_scopes": [READ]})
    return {"rules": rules}


@pytest.fixture
def delegated_env(tmp_path):
    settings = settings_for_delegation(tmp_path / "delegation.sqlite3")
    with TestClient(create_app(settings)) as client:
        yield client, {"Authorization": f"Bearer {settings.admin_key}"}, client.app.state.core


def payload(agent_id, subject=ALICE, *, scopes=(READ,), conversation=None, expires_at=None, parent=None):
    return {
        "agent_id": agent_id, "approved_task": "sales", "budget_limit": 1000,
        **({"external_conversation_id": conversation, "reuse_active": True} if conversation is not None else {}),
        "delegation": {
            "end_user_id": subject, "scopes": scopes,
            "expires_at": expires_at if expires_at is not None else time.time() + 600,
            **({"parent_session_id": parent} if parent is not None else {}),
        },
    }


def issue(client, headers, agent, *args, **kwargs):
    response = client.post("/admin/sessions", headers=headers, json=payload(agent["agent_id"], *args, **kwargs))
    return response.raise_for_status().json()["session_id"]


def invoke(client, headers, session, request_id, *, name="catalog_lookup", sku="SKU-100", **extra):
    return client.post("/v1/tools/call", headers=headers, json={
        "session_id": session, "request_id": request_id, "name": name, "arguments": {"sku": sku, **extra},
    }).raise_for_status().json()


def assert_denied(result, reason):
    assert result["decision"]["decision"] == "DENY"
    assert result["decision"]["reason_code"] == reason
    assert result["outcome"] is None and result["result"] is None


def test_scope_intersection_is_strict_and_order_independent():
    assert intersect_scopes((READ, DISCOUNT), (DISCOUNT, READ), (READ,)) == {READ}
    assert intersect_scopes((READ,), (DISCOUNT,), (READ, DISCOUNT)) == set()
    assert intersect_scopes((), (READ,), (READ,)) == set()


def test_two_subjects_and_resources_use_server_derived_boundary(delegated_env, monkeypatch):
    client, admin, core = delegated_env
    agent, auth = register(client, admin, agent_policy=manifest())
    issuer_id, trusted = issuer(client, admin, agent["agent_id"])
    alice = issue(client, trusted, agent)
    bob = issue(client, trusted, agent, BOB)
    token = secrets.token_urlsafe(32)
    lease_environment(monkeypatch, STORE_ENV, token, READ, STORE_URL)
    seen = []

    def upstream(request):
        subject = request.headers["X-SOC-Delegated-Subject"]
        sku = request.url.params["sku"]
        assert (subject, sku) in {(ALICE, "SKU-100"), (BOB, "SKU-200")}
        assert request.headers["X-SOC-Delegated-Scope"] == READ
        seen.append((subject, sku))
        return httpx.Response(200, json={**ITEM, "sku": sku})

    mock_upstream(monkeypatch, catalogue, upstream)
    assert invoke(client, auth, alice, "local-obo")["outcome"]["status"] == "SUCCEEDED"
    assert_denied(invoke(client, auth, agent["session_id"], "legacy-bypass", name=STORE_TOOL), "DELEGATION_REQUIRED")
    spoof = auth | {"X-SOC-Delegated-Subject": BOB, "X-SOC-Delegated-Scope": DISCOUNT, "X-End-User-Id": BOB}
    assert_denied(invoke(client, spoof, alice, "header-spoof", name=STORE_TOOL, sku="SKU-200"), "DELEGATED_RESOURCE_DENIED")
    assert_denied(invoke(client, auth, alice, "arg-spoof", name=STORE_TOOL, end_user_id=BOB), "INVALID_OR_UNSUPPORTED_ACTION")
    assert_denied(invoke(client, auth, alice, "scope-spoof", name=STORE_TOOL, scopes=[DISCOUNT]), "INVALID_OR_UNSUPPORTED_ACTION")
    assert_denied(invoke(client, spoof, alice, "scope-missing", name="discount_apply", percentage=11), "DELEGATED_SCOPE_DENIED")
    assert seen == []
    issued = client.post("/admin/sessions", headers=auth, json=payload(agent["agent_id"], BOB))
    assert issued.status_code == 401
    assert invoke(client, spoof, alice, "rightful-alice", name=STORE_TOOL)["result"]["sku"] == "SKU-100"
    assert invoke(client, auth, bob, "rightful-bob", name=STORE_TOOL, sku="SKU-200")["result"]["sku"] == "SKU-200"
    assert seen == [(ALICE, "SKU-100"), (BOB, "SKU-200")]
    with core.db.read_store() as repository:
        row = core._session(repository, agent["agent_id"], alice)
        internal = core._context(repository, row)
        assert internal.delegation.end_user_id == ALICE
        assert internal.delegation.issuer_id == issuer_id
        assert internal.delegation.scopes == (READ,)
    context = client.get(f"/v1/context/{alice}", headers=auth).raise_for_status().json()
    assert context["delegation_active"] is True and "delegation" not in context


def test_rollover_keeps_subject_and_cannot_widen_scopes(delegated_env):
    client, admin, _ = delegated_env
    agent, auth = register(client, admin, agent_policy=manifest())
    _, trusted = issuer(client, admin, agent["agent_id"])
    base = payload(agent["agent_id"], scopes=(READ, DISCOUNT), conversation="obo-renewal")
    current = client.post("/admin/sessions", headers=trusted, json=base).raise_for_status().json()["session_id"]
    assert client.post("/admin/sessions", headers=trusted, json=base).status_code == 200

    for modified in (
        {**base, "delegation": {**base["delegation"], "end_user_id": BOB}},
        {key: value for key, value in base.items() if key != "delegation"},
    ):
        rejected = client.post("/admin/sessions", headers=trusted, json=modified)
        assert rejected.status_code == 409 and rejected.json()["error"]["code"] == "DELEGATION_BINDING_CHANGED"
    assert client.post("/admin/sessions", headers=admin, json=base).status_code == 409

    narrower = {**base, "delegation": {**base["delegation"], "scopes": [READ]}}
    response = client.post("/admin/sessions", headers=trusted, json=narrower)
    renewed = response.raise_for_status().json()["session_id"]
    assert response.status_code == 201 and renewed != current
    assert client.post("/admin/sessions", headers=trusted, json=base).status_code == 409
    assert_denied(invoke(client, auth, current, "closed-lease"), "SESSION_NOT_ACTIVE")
    assert_denied(invoke(client, auth, renewed, "cannot-use-old-scope", name="discount_apply", percentage=7), "DELEGATED_SCOPE_DENIED")
    assert invoke(client, auth, renewed, "narrowed-lease")["outcome"]["status"] == "SUCCEEDED"


def test_handoff_cannot_expand_parent_user_or_agent_authority(delegated_env, monkeypatch):
    client, admin, core = delegated_env
    parent, _ = register(client, admin, agent_policy=manifest(store=False))
    child, auth = register(client, admin, agent_policy=manifest(approve_discount=False))
    _, scoped = issuer(client, admin, child["agent_id"])
    parent_session = issue(client, admin, parent, scopes=(READ, DISCOUNT))
    until = time.time() + 300
    other_user = client.post("/admin/sessions", headers=admin, json=payload(
        child["agent_id"], BOB, expires_at=until, parent=parent_session))
    assert other_user.status_code == 403
    crossed_issuer = client.post("/admin/sessions", headers=scoped, json=payload(
        child["agent_id"], expires_at=until, parent=parent_session))
    assert crossed_issuer.status_code == 403

    session = issue(client, admin, child, parent=parent_session, expires_at=until)
    with monkeypatch.context() as patch:
        def no_credentials(*_args, **_kwargs):
            pytest.fail("A handoff exceeding parent scope reached the broker")
        patch.setattr(core.broker, "resolve", no_credentials)
        assert_denied(invoke(client, auth, session, "child-bypass", name=STORE_TOOL), "DELEGATION_HANDOFF_DENIED")
    assert invoke(client, auth, session, "child-read")["outcome"]["status"] == "SUCCEEDED"
    assert_denied(invoke(client, auth, session, "child-ungranted-write", name="discount_apply", percentage=7),
                  "DELEGATED_SCOPE_DENIED")

    parent_read = issue(client, admin, parent)
    wider = client.post("/admin/sessions", headers=admin, json=payload(
        child["agent_id"], scopes=(READ, DISCOUNT), expires_at=until, parent=parent_read))
    assert wider.status_code == 403 and wider.json()["error"]["code"] == "DELEGATION_HANDOFF_DENIED"
    inherited = issue(client, admin, child, scopes=(DISCOUNT,), parent=parent_session, expires_at=until)
    gated = invoke(client, auth, inherited, "parent-approval", name="discount_apply", percentage=7)
    assert gated["decision"]["decision"] == "REQUIRE_APPROVAL" and gated["outcome"] is None
    client.post(f"/admin/sessions/{parent_session}/delegation/revoke", headers=admin).raise_for_status()
    assert_denied(invoke(client, auth, session, "revoked-ancestor"), "DELEGATION_REVOKED")


def test_expiry_revocation_and_replay_fail_before_dispatch(delegated_env, monkeypatch):
    client, admin, core = delegated_env
    agent, auth = register(client, admin, agent_policy=manifest())
    issuer_id, trusted = issuer(client, admin, agent["agent_id"])
    expires = time.time() + 20
    expiring = issue(client, trusted, agent, expires_at=expires)
    active = issue(client, admin, agent, conversation="revoked-conversation")
    assert invoke(client, auth, active, "completed-before-revoke")["outcome"]["status"] == "SUCCEEDED"
    next_lease = issue(client, admin, agent, conversation="revoked-conversation")
    assert next_lease != active
    assert invoke(client, auth, next_lease, "before-root-revoke")["outcome"]["status"] == "SUCCEEDED"
    assert client.post(f"/admin/sessions/{active}/delegation/revoke", headers=trusted).status_code == 403
    client.post(f"/admin/sessions/{active}/delegation/revoke", headers=admin).raise_for_status()
    assert_denied(invoke(client, auth, next_lease, "before-root-revoke"), "DELEGATION_REVOKED")
    assert client.post("/admin/sessions", headers=admin, json=payload(
        agent["agent_id"], conversation="revoked-conversation")).status_code == 403

    with monkeypatch.context() as patch:
        patch.setattr("app.core.now", lambda: expires + 1)
        assert_denied(invoke(client, auth, expiring, "expired", name=STORE_TOOL), "DELEGATION_EXPIRED")
    issuer_lease = issue(client, trusted, agent)
    client.post(f"/admin/operators/{issuer_id}/revoke", headers=admin).raise_for_status()
    with monkeypatch.context() as patch:
        def no_credentials(*_args, **_kwargs):
            pytest.fail("A revoked grant reached the broker")
        patch.setattr(core.broker, "resolve", no_credentials)
        assert_denied(invoke(client, auth, issuer_lease, "issuer-revoked", name=STORE_TOOL), "DELEGATION_REVOKED")


def test_revocation_during_broker_resolution_prevents_external_dispatch(delegated_env, monkeypatch):
    client, admin, core = delegated_env
    agent, auth = register(client, admin, agent_policy=manifest())
    session = issue(client, admin, agent)
    lease_environment(monkeypatch, STORE_ENV, secrets.token_urlsafe(32), READ, STORE_URL)
    original = core.broker.resolve
    operator = core.authenticate_admin(admin["Authorization"])

    def revoke_during_resolution(*args, **kwargs):
        credential = original(*args, **kwargs)
        core.revoke_session_delegation(session, operator)
        return credential

    def do_not_dispatch(_request):
        pytest.fail("A delegation revoked after claim reached the catalogue")

    monkeypatch.setattr(core.broker, "resolve", revoke_during_resolution)
    mock_upstream(monkeypatch, catalogue, do_not_dispatch)
    result = invoke(client, auth, session, "revoke-after-claim", name=STORE_TOOL)
    assert result["decision"]["decision"] == "ALLOW"
    assert result["outcome"]["reason_code"] == "EXECUTION_CONTEXT_CHANGED"
    assert result["result"] is None
    assert_denied(invoke(client, auth, session, "revoke-after-claim", name=STORE_TOOL), "DELEGATION_REVOKED")


def test_approval_is_single_use_and_nontransferable(delegated_env):
    client, admin, _ = delegated_env
    agent, auth = register(client, admin, agent_policy=manifest())
    alice = issue(client, admin, agent, scopes=(DISCOUNT,))
    bob = issue(client, admin, agent, BOB, scopes=(DISCOUNT,))
    alice_hold = invoke(client, auth, alice, "same-reference", name="discount_apply", percentage=14)["decision"]
    bob_hold = invoke(client, auth, bob, "same-reference", name="discount_apply", sku="SKU-200", percentage=14)["decision"]
    assert alice_hold["decision"] == bob_hold["decision"] == "REQUIRE_APPROVAL"
    assert alice_hold["action_fingerprint"] != bob_hold["action_fingerprint"]
    queue = client.get("/admin/approvals/pending", headers=admin).raise_for_status().json()
    assert {row["decision_id"] for row in queue if row.get("delegated")} == {
        alice_hold["decision_id"], bob_hold["decision_id"],
    }
    assert ALICE not in str(queue) and BOB not in str(queue)
    alice_proof = {"action_fingerprint": alice_hold["action_fingerprint"]}
    assert client.post(f"/admin/decisions/{bob_hold['decision_id']}/approve", headers=admin, json=alice_proof).status_code == 409
    client.post(f"/admin/decisions/{alice_hold['decision_id']}/approve", headers=admin, json=alice_proof).raise_for_status()
    allowed = invoke(client, auth, alice, "same-reference", name="discount_apply", percentage=14)
    assert allowed["outcome"]["status"] == "SUCCEEDED"
    assert invoke(client, auth, alice, "same-reference", name="discount_apply", percentage=14)["decision"]["replayed"]
    assert invoke(client, auth, bob, "same-reference", name="discount_apply", sku="SKU-200", percentage=14)["outcome"] is None
    independent = invoke(client, auth, alice, "other-reference", name="discount_apply", percentage=14)
    assert independent["decision"]["decision"] == "REQUIRE_APPROVAL" and independent["outcome"] is None


def test_shadow_uses_candidate_scope_without_providing_authority(delegated_env):
    from .test_shadow import select_candidate, shadow_events

    client, admin, _ = delegated_env
    agent, auth = register(client, admin, agent_policy=manifest())
    select_candidate(client, admin, agent["agent_id"], manifest(read_scopes=()))
    session = issue(client, admin, agent)
    response = invoke(client, auth, session, "delegated-shadow")
    assert response["outcome"]["status"] == "SUCCEEDED"
    observed, = shadow_events(client, admin)
    assert observed["details"]["delegated"] is True
    assert observed["details"]["effective_result"] == "ALLOW"
    assert observed["details"]["would_be_decision"] == "would_deny"
    assert ALICE not in str(observed)


def test_migration_0012_encrypts_new_fields_and_restores_wal(tmp_path, monkeypatch):
    settings = settings_for_delegation(tmp_path / "delegation.sqlite3")
    admin = {"Authorization": f"Bearer {settings.admin_key}"}
    before_path = tmp_path / "before-0012.sqlite3"
    with monkeypatch.context() as old:
        old.setattr(migrations, "MIGRATIONS", migrations.MIGRATIONS[:11])
        with TestClient(create_app(replace(settings, delegation_resources={}))) as legacy:
            agent, auth = register(legacy, admin, agent_policy=policy())
            assert invoke(legacy, auth, agent["session_id"], "pre-delegation-history")["outcome"]["status"] == "SUCCEEDED"
            before = audit(legacy, admin)
            old_core = legacy.app.state.core
            assert journal_identity(backup_database(settings.db_path, before_path)) == before

    snapshot = tmp_path / "obo-online.sqlite3"
    with TestClient(create_app(settings)) as client:
        assert audit(client, admin) == before
        core = client.app.state.core
        client.put(f"/admin/agents/{agent['agent_id']}/policy", headers=admin, json=manifest()).raise_for_status()
        sid = issue(client, admin, agent, scopes=(READ, DISCOUNT))
        with closing(sqlite3.connect(settings.db_path)) as reader:
            reader.execute("BEGIN")
            reader.execute("SELECT MAX(seq) FROM events").fetchone()
            assert invoke(client, auth, sid, "after-0012")["outcome"]["status"] == "SUCCEEDED"
            assert settings.db_path.with_suffix(".sqlite3-wal").stat().st_size > 0
            expected = audit(client, admin)
            assert journal_identity(backup_database(settings.db_path, snapshot)) == expected
        with closing(sqlite3.connect(settings.db_path)) as raw:
            assert raw.execute("SELECT 1 FROM schema_migrations WHERE version='0012'").fetchone() == (1,)
            assert raw.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0] == "0014"
            for table, column in (("session_delegations", "grant"), ("decisions", "delegation_binding")):
                assert column in SENSITIVE_COLUMNS[table]
                protected, = raw.execute(f"SELECT {column} FROM {table} WHERE {column} IS NOT NULL").fetchone()
                assert is_envelope(protected) and ALICE.encode() not in protected and READ.encode() not in protected
            assert raw.execute("PRAGMA foreign_key_check").fetchall() == []
        for file in (settings.db_path, settings.db_path.with_suffix(".sqlite3-wal"), snapshot):
            if file.exists():
                assert ALICE.encode() not in file.read_bytes()
        assert ALICE not in client.get("/admin/export.ndjson", headers=admin).raise_for_status().text
        restored = tmp_path / "restored-0012.sqlite3"
        shutil.copy2(snapshot, restored)
        keys = core.db.key_provider
        assert journal_identity(cli("verify_audit", "--db", restored, "--key-dir", keys.directory)) == expected
        cli("rotate_data_keys", "--db", restored, "--key-dir", keys.directory, "reencrypt", "--to-key",
            "delegation-restore-2", "--operation-id", "delegation-rotate-2", "--create-key")

    assert journal_identity(verify_database(before_path, key_provider=old_core.db.key_provider)) == before
    with TestClient(create_app(replace(settings, db_path=restored), key_provider=keys)) as recovered:
        assert audit(recovered, admin) == expected
        assert invoke(recovered, auth, sid, "after-0012")["decision"]["replayed"]
