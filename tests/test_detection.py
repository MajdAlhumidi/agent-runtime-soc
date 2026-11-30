from .conftest import action, register


def test_review_signals_correlate_and_reference_evidence(environment):
    client, admin, core = environment
    a, auth = register(client, admin, budget=1)
    sid = a["session_id"]
    client.post("/v1/decisions", headers=auth, json=action(sid,"allowed")).raise_for_status()
    denied = action(sid,"not-permitted",sku="SKU-200")
    client.post("/v1/decisions", headers=auth, json=denied).raise_for_status()
    client.post("/v1/decisions", headers=auth, json=denied).raise_for_status()
    client.post("/v1/decisions", headers=auth, json=action(sid,"budget-review")).raise_for_status()
    incidents = client.get("/admin/incidents", headers=admin).json()
    assert len(incidents) == 1 and incidents[0]["session_id"] == sid
    assert incidents[0]["risk_score"] == 60 and incidents[0]["response_policy"] == "REVIEW_REQUIRED"
    detail = client.get(f"/admin/incidents/{incidents[0]['incident_id']}", headers=admin).json()
    assert len(detail["evidence"]) == 2
    assert all(item["event"]["event_id"] and item["explanation"] for item in detail["evidence"])
    assert client.get(f"/v1/context/{sid}", headers=auth).json()["status"] == "active"
    client.post(f"/admin/incidents/{incidents[0]['incident_id']}/status", headers=admin, json={"status":"acknowledged"}).raise_for_status()
    assert client.get("/admin/incidents", headers=admin).json()[0]["status"] == "acknowledged"


def test_routine_actions_do_not_open_review(environment):
    client, admin, _ = environment
    a, auth = register(client, admin)
    client.post("/v1/decisions", headers=auth, json=action(a["session_id"],"read")).raise_for_status()
    client.post("/v1/decisions", headers=auth, json=action(a["session_id"],"review","discount_apply",percentage=10)).raise_for_status()
    assert client.get("/admin/incidents", headers=admin).json() == []


def test_operator_timeline_includes_actual_outcome(environment):
    client, admin, _ = environment
    a, auth = register(client, admin)
    body = {"session_id":a["session_id"], "request_id":"timeline-demo", "name":"discount_apply", "arguments":{"sku":"SKU-100","percentage":7}}
    first = client.post("/v1/tools/call", headers=auth, json=body).json()["decision"]
    route = f"/admin/decisions/{first['decision_id']}/timeline"
    pending = client.get(route, headers=admin).json()
    assert pending["outcome"] is None and pending["confirmed_mock_executions"] == 0
    client.post(f"/admin/decisions/{first['decision_id']}/approve", headers=admin, json={"action_fingerprint":first["action_fingerprint"]}).raise_for_status()
    client.post("/v1/tools/call", headers=auth, json=body).raise_for_status()
    final = client.get(route, headers=admin).json()
    assert final["decision"]["request_id"] == body["request_id"]
    assert final["outcome"]["status"] == "SUCCEEDED" and final["confirmed_mock_executions"] == 1
    assert final["approvals"][0]["consumed_at"] is not None
    assert {"approval.granted","approval.consumed","tool.outcome"} <= {e["event_type"] for e in final["events"]}
