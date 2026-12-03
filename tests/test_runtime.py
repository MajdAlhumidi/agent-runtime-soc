from .conftest import register, policy


def test_memory_provenance_isolation_and_metadata_only_events(environment):
    client, admin, _ = environment
    a, auth = register(client, admin)
    sid = a["session_id"]
    write = client.post("/v1/memory/write", headers=auth, json={"session_id":sid,"request_id":"memory-write","key":"demo-note","value":"synthetic note for fixture"}).json()
    assert write["outcome"]["status"] == "SUCCEEDED"
    provenance = write["result"]["provenance_id"]
    assert write["result"]["revision"] == provenance
    assert write["result"]["source_ref"] == write["decision"]["decision_id"]
    assert write["result"]["trust_labels"] == ["untrusted_external"]
    read = client.post("/v1/memory/read", headers=auth, json={"session_id":sid,"request_id":"memory-read","key":"demo-note"}).json()
    assert read["result"]["value"] == "synthetic note for fixture" and read["result"]["provenance_id"] == provenance
    another = client.post("/admin/sessions", headers=admin, json={"agent_id":a["agent_id"],"approved_task":"sales","budget_limit":10}).json()["session_id"]
    absent = client.post("/v1/memory/read", headers=auth, json={"session_id":another,"request_id":"own-other-session","key":"demo-note"}).json()
    assert absent["outcome"]["status"] == "FAILED" and absent["result"] is None
    events = client.get("/admin/events", headers=admin).json()
    assert "synthetic note for fixture" not in str(events)
    memory_events = [e for e in events if e["event_type"] == "memory.outcome" and e["details"].get("provenance")]
    assert len(memory_events) == 2 and all(e["details"]["provenance"]["session_id"] == sid for e in memory_events)
    denied = client.post("/v1/memory/delete", headers=auth, json={
        "session_id": sid, "request_id": "memory-delete-denied", "key": "demo-note", "if_revision": provenance,
    }).raise_for_status().json()
    assert denied["decision"]["decision"] == "DENY" and denied["result"] is None


def test_memory_write_requires_explicit_permission(environment):
    client, admin, core = environment
    manifest = policy()
    manifest["rules"] = [r for r in manifest["rules"] if r["name"] != "memory_write"]
    a, auth = register(client, admin, agent_policy=manifest)
    r = client.post("/v1/memory/write", headers=auth, json={"session_id":a["session_id"],"request_id":"memory-policy","key":"demo-note","value":"fixture"}).json()
    assert r["decision"]["decision"] == "DENY" and r["outcome"] is None
    with core.db.read() as c:
        assert c.execute("SELECT COUNT(*) FROM memory_entries").fetchone()[0] == 0


def test_observation_dedup_and_uncertain_signal(environment):
    client, admin, _ = environment
    a, auth = register(client, admin)
    data = {"session_id":a["session_id"],"observation_id":"fixture-review","category":"input_review","result":"review_requested","byte_count":12}
    first = client.post("/v1/runtime/observe", headers=auth, json=data).json()
    second = client.post("/v1/runtime/observe", headers=auth, json=data).json()
    assert first["event_id"] == second["event_id"]
    incidents = client.get("/admin/incidents", headers=admin).json()
    assert len(incidents) == 1 and incidents[0]["confidence"] == 0.4
    assert incidents[0]["response_policy"] == "REVIEW_REQUIRED"
    assert client.get(f"/v1/context/{a['session_id']}", headers=auth).json()["status"] == "active"
