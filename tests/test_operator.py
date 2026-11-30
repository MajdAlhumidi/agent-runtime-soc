import json
from .conftest import action, register


def test_authenticated_event_stream(environment):
    client, admin, _ = environment
    a, auth = register(client, admin)
    assert client.get("/admin/stream?once=true", headers=auth).status_code == 401
    with client.stream("GET", "/admin/stream?once=true", headers=admin) as response:
        assert response.status_code == 200 and response.headers["content-type"].startswith("text/event-stream")
        lines = [line for line in response.iter_lines() if line.startswith("data: ")]
    events = [json.loads(line[6:]) for line in lines]
    assert any(e["event_type"] == "agent.registered" and e["agent_id"] == a["agent_id"] for e in events)
    assert a["agent_token"] not in str(events)


def test_analyst_cites_actual_evidence_and_external_is_opt_in(environment):
    client, admin, _ = environment
    a, auth = register(client, admin)
    client.post("/v1/decisions", headers=auth, json=action(a["session_id"], "review", sku="SKU-200")).raise_for_status()
    incident = client.get("/admin/incidents", headers=admin).json()[0]
    url = f"/admin/incidents/{incident['incident_id']}"
    detail = client.get(url, headers=admin).json()
    summary = client.post(url+"/summary", headers=admin, json={}).json()
    assert summary["source"] == "offline_deterministic" and summary["uncertainty"]
    assert set(summary["citations"]) == {e["event"]["event_id"] for e in detail["evidence"]}
    assert client.post(url+"/summary", headers=admin, json={"external":True}).status_code == 403
    assert client.get(f"/v1/context/{a['session_id']}", headers=auth).json()["status"] == "active"
