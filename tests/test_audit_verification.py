"""Verify the local chain against damage to disposable SQLite fixtures."""

from contextlib import closing
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

import pytest

from app.gateways import llm

from .conftest import register


AUDIT_ROUTE = "/admin/audit/verify"
ROOT = Path(__file__).resolve().parents[1]
CHAT = {
    "model": "soc-fixture-sales",
    "messages": [{"role": "user", "content": "lookup SKU-100"}],
    "max_tokens": 32,
}


def verify_cli(path):
    return subprocess.run(
        [sys.executable, "-m", "scripts.verify_audit", "--db", str(path)],
        cwd=ROOT, capture_output=True, text=True, timeout=20,
    )


def run_fixture_model(client, auth, session, request_id):
    return client.post("/v1/chat/completions", json=CHAT, headers={
        **auth, "X-SOC-Session": session, "X-SOC-Request-ID": request_id,
    })


@pytest.mark.parametrize("damage", [
    "modify_payload", "remove_event", "remove_integrity", "remove_middle_pair", "remove_tail_pair",
    "reorder_pairs", "downgrade_canonical_version", "modify_chain_id", "noninteger_sequence",
])
def test_api_and_cli_report_the_exact_first_damaged_sequence(environment, damage):
    client, admin, core = environment
    agent, auth = register(client, admin)
    session = agent["session_id"]
    run_fixture_model(client, auth, session, "audit-damage-fixture").raise_for_status()
    original = client.get(AUDIT_ROUTE, headers=admin).raise_for_status().json()
    assert original["status"] == "verified"

    # Simulate file damage outside the running application, in its temporary test database.
    with closing(sqlite3.connect(core.db.path)) as connection, connection:
        connection.execute("PRAGMA foreign_keys=OFF")
        sequences = [seq for (seq,) in connection.execute(
            "SELECT seq FROM audit_integrity WHERE canonical_version=1 ORDER BY seq"
        )]
        assert len(sequences) >= 4
        middle, successor = sequences[1:3]
        broken = middle
        if damage == "modify_payload":
            with core.db.read() as protected:
                payload, = protected.execute("SELECT payload FROM soc_read_events WHERE seq=?", (middle,)).fetchone()
                changed = json.loads(payload)
                changed["details"]["fixture"] = "tampered audit fixture"
                sealed, = protected.execute("SELECT soc_seal('default','events','payload',?)",
                                            (json.dumps(changed),)).fetchone()
            connection.execute("UPDATE events SET payload=? WHERE seq=?", (sealed, middle))
        elif damage == "remove_event":
            connection.execute("DELETE FROM events WHERE seq=?", (middle,))
        elif damage == "remove_integrity":
            connection.execute("DELETE FROM audit_integrity WHERE seq=?", (middle,))
        elif damage in {"remove_middle_pair", "remove_tail_pair"}:
            broken = sequences[-1] if damage == "remove_tail_pair" else middle
            connection.execute("DELETE FROM audit_integrity WHERE seq=?", (broken,))
            connection.execute("DELETE FROM events WHERE seq=?", (broken,))
        elif damage == "reorder_pairs":
            staging_seq = sequences[-1] + 1
            for table in ("events", "audit_integrity"):
                connection.execute(f"UPDATE {table} SET seq=? WHERE seq=?", (staging_seq, middle))
                connection.execute(f"UPDATE {table} SET seq=? WHERE seq=?", (middle, successor))
                connection.execute(f"UPDATE {table} SET seq=? WHERE seq=?", (successor, staging_seq))
        elif damage == "downgrade_canonical_version":
            connection.execute("UPDATE audit_integrity SET canonical_version=0 WHERE seq=?", (middle,))
        elif damage == "modify_chain_id":
            connection.execute("UPDATE audit_integrity SET chain_id='different-fixture-chain' WHERE seq=?", (middle,))
        elif damage == "noninteger_sequence":
            for table in ("events", "audit_integrity"):
                connection.execute(f"UPDATE {table} SET seq=? WHERE seq=?", ("invalid-sequence", middle))

    local = verify_cli(core.db.path)
    assert local.returncode != 0, local.stdout
    assert "tampered audit fixture" not in local.stdout + local.stderr
    cli_report = json.loads(local.stdout)
    api_report = client.get(AUDIT_ROUTE, headers=admin).raise_for_status().json()
    assert cli_report["status"] == api_report["status"] == "failed"
    assert cli_report["first_inconsistent_seq"] == api_report["first_inconsistent_seq"] == broken
    assert api_report["writes_blocked"]


def test_verification_keeps_reader_scope_and_does_not_append_events(environment):
    client, admin, core = environment
    agent, auth = register(client, admin)
    viewer = client.post("/admin/operators", headers=admin, json={
        "role": "viewer", "label": "audit-reader-fixture",
    }).raise_for_status().json()
    issuer = client.post("/admin/operators", headers=admin, json={
        "role": "session_issuer", "label": "audit-issuer-fixture", "allowed_agent_ids": [agent["agent_id"]],
    }).raise_for_status().json()
    baseline = client.get(AUDIT_ROUTE, headers=admin).raise_for_status().json()
    local = verify_cli(core.db.path)
    assert local.returncode == 0, local.stderr
    cli_report = json.loads(local.stdout)
    api_report = client.get(AUDIT_ROUTE, headers={
        "Authorization": f"Bearer {viewer['operator_token']}",
    }).raise_for_status().json()
    assert cli_report["status"] == api_report["status"] == "verified"
    for field in ("checked_events", "last_seq", "head_digest"):
        assert cli_report[field] == api_report[field] == baseline[field]
    assert client.get(AUDIT_ROUTE, headers=auth).status_code == 401
    assert client.get(AUDIT_ROUTE, headers={"Authorization": f"Bearer {issuer['operator_token']}"}).status_code == 403


def test_cli_does_not_create_an_absent_database(tmp_path):
    absent = tmp_path / "absent.sqlite3"
    result = verify_cli(absent)
    assert result.returncode != 0
    assert not absent.exists()


def test_v1_integrity_write_failure_rolls_back_before_dispatch(environment, monkeypatch):
    client, admin, core = environment
    agent, auth = register(client, admin)
    session = agent["session_id"]
    request_id = "audit-write-retry-fixture"
    baseline = client.get(AUDIT_ROUTE, headers=admin).raise_for_status().json()
    downstream_calls = []
    fixture_completion = llm.fixture_completion

    def count_downstream(body):
        downstream_calls.append(body)
        return fixture_completion(body)

    monkeypatch.setattr(llm, "fixture_completion", count_downstream)
    # Fail the chain insert after the audit event and decision are staged in the same transaction.
    with core.db.write() as connection:
        connection.execute("""CREATE TRIGGER reject_v1_audit_fixture BEFORE INSERT ON audit_integrity
            WHEN NEW.canonical_version=1 BEGIN SELECT RAISE(ABORT, 'synthetic chain write failure'); END""")
    response = run_fixture_model(client, auth, session, request_id)
    assert response.status_code == 503
    assert response.json()["error"] == {"code": "AUDIT_WRITE_FAILED", "decision": "DENY"}
    assert downstream_calls == []
    assert client.get(f"/v1/context/{session}", headers=auth).raise_for_status().json()["budget_used"] == 0
    with core.db.read() as connection:
        assert connection.execute("SELECT 1 FROM soc_read_decisions WHERE request_id=?", (request_id,)).fetchone() is None
        assert connection.execute("SELECT 1 FROM soc_read_outcomes WHERE request_id=?", (request_id,)).fetchone() is None
        assert connection.execute("SELECT MAX(seq) FROM events").fetchone()[0] == baseline["last_seq"]
    unchanged = client.get(AUDIT_ROUTE, headers=admin).raise_for_status().json()
    assert unchanged["status"] == "verified" and unchanged["head_digest"] == baseline["head_digest"]

    with core.db.write() as connection:
        connection.execute("DROP TRIGGER reject_v1_audit_fixture")
    run_fixture_model(client, auth, session, request_id).raise_for_status()
    assert len(downstream_calls) == 1
    assert client.get(f"/v1/context/{session}", headers=auth).raise_for_status().json()["budget_used"] > 0
    assert client.get(AUDIT_ROUTE, headers=admin).raise_for_status().json()["status"] == "verified"
