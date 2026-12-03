"""Evidence-backed posture and explicitly scoped defensive response fixtures."""
import sqlite3
from .conftest import action, policy, register
from .test_gateways import call


def test_posture_reports_observation_separately_from_configuration(environment):
    client,admin,_=environment
    empty=client.get("/admin/posture",headers=admin).json()
    assert len(empty["controls"])==7 and empty["summary"]["registered_agents"]==0
    a,auth=register(client,admin)
    declared=client.get("/admin/posture",headers=admin).json()
    assert declared["summary"]["agents_with_gateway_evidence"]==0
    assert all(p["declared"] and p["observed_count"]==0 for p in declared["agents"][0]["coverage"])
    call(client,auth,a["session_id"],"coverage-lookup").raise_for_status()
    observation=client.post("/v1/runtime/observe",headers=auth,json={"session_id":a["session_id"],"observation_id":"source-review",
        "category":"input_review","result":"review_requested","byte_count":16,"content_origin":"file"}).json()
    posture=client.get("/admin/posture",headers=admin).json()
    assert posture["summary"]["agents_with_gateway_evidence"]==1
    paths={p["id"]:p for p in posture["agents"][0]["coverage"]}
    assert paths["tools"]["observed_count"]==1 and paths["tools"]["enforcement"]=="preventive"
    assert paths["runtime"]["enforcement"]=="observation_only" and paths["runtime"]["last_event_id"]==observation["event_id"]
    assert paths["llm"]["status"]=="configured" and paths["llm"]["observed_count"]==0
    event=client.get(f"/admin/events/{observation['event_id']}",headers=admin).json()
    assert event["details"]["content_origin"]=="file" and event["details"]["content_trust"]=="agent_reported_untrusted"
    for control in posture["controls"]:
        for eid in control["evidence_ids"]:
            assert client.get(f"/admin/events/{eid}",headers=admin).status_code==200
    assert a["agent_token"] not in str(posture)
    assert posture["journal"]["status"]=="checkpoint_consistent"


def configure_response(client,admin,agent_id,*,policy_version=1,response_version=0,mode="freeze_on_budget_exhaustion"):
    return client.post(f"/admin/agents/{agent_id}/response-policy",headers=admin,json={"mode":mode,
        "expected_policy_version":policy_version,"expected_response_version":response_version})


def test_only_explicit_budget_policy_contains_one_session(environment):
    client,admin,core=environment
    a,auth=register(client,admin,budget=1)
    other=client.post("/admin/sessions",headers=admin,json={"agent_id":a["agent_id"],"approved_task":"sales","budget_limit":10}).json()
    b,auth_b=register(client,admin,budget=10,name="Other protected agent")
    sid=a["session_id"]
    assert client.post("/v1/decisions",headers=auth,json=action(sid,"first-credit")).json()["decision"]=="ALLOW"
    assert client.post("/v1/decisions",headers=auth,json=action(sid,"manual-denial")).json()["reason_code"]=="BUDGET_EXHAUSTED"
    assert client.get(f"/v1/context/{sid}",headers=auth).json()["status"]=="active"
    rule=configure_response(client,admin,a["agent_id"]).json()
    assert rule["effective_mode"]=="freeze_on_budget_exhaustion" and rule["version"]==1
    assert configure_response(client,admin,a["agent_id"]).status_code==409
    # An untrusted review report cannot trigger the deterministic response.
    client.post("/v1/runtime/observe",headers=auth,json={"session_id":other["session_id"],"observation_id":"review-only",
        "category":"input_review","result":"review_requested","content_origin":"web"}).raise_for_status()
    assert client.get(f"/v1/context/{other['session_id']}",headers=auth).json()["status"]=="active"
    body=action(sid,"approved-response-denial")
    denial=client.post("/v1/decisions",headers=auth,json=body).json()
    assert denial["decision"]=="DENY" and denial["reason_code"]=="BUDGET_EXHAUSTED"
    assert client.get(f"/v1/context/{sid}",headers=auth).json()["status"]=="frozen"
    assert client.get(f"/v1/context/{other['session_id']}",headers=auth).json()["status"]=="active"
    assert client.get(f"/v1/context/{b['session_id']}",headers=auth_b).json()["status"]=="active"
    assert client.post("/v1/decisions",headers=auth,json=body).json()["replayed"]
    events=client.get(f"/admin/decisions/{denial['decision_id']}/timeline",headers=admin).json()["events"]
    trigger=next(e for e in events if e["event_type"]=="policy.decision")
    responses=[e for e in events if e["event_type"]=="response.executed"]
    assert len(responses)==1 and responses[0]["details"]["triggering_event_id"]==trigger["event_id"]
    assert responses[0]["actor_type"]=="service" and responses[0]["session_id"]==sid
    incidents=client.get("/admin/incidents",headers=admin).json()
    assert any(i["session_id"]==sid and i["response_policy"]=="POLICY_CONTAINMENT_RECORDED" for i in incidents)
    assert any(i["session_id"]==other["session_id"] and i["response_policy"]=="REVIEW_REQUIRED" for i in incidents)
    with core.db.read() as c:
        assert c.execute("SELECT COUNT(*) FROM response_actions").fetchone()[0]==1
    posture=client.get("/admin/posture",headers=admin).json()
    assert posture["summary"]["executed_responses"]==1 and posture["responses"][0]["triggering_event_id"]==trigger["event_id"]


def test_policy_change_requires_response_reauthorization(environment):
    client,admin,_=environment
    a,auth=register(client,admin,budget=1)
    configure_response(client,admin,a["agent_id"]).raise_for_status()
    client.put(f"/admin/agents/{a['agent_id']}/policy",headers=admin,json=policy()).raise_for_status()
    response=client.get("/admin/posture",headers=admin).json()["agents"][0]["response_policy"]
    assert response["status"]=="needs_reauthorization" and response["effective_mode"]=="manual_review"
    assert client.post("/v1/decisions",headers=auth,json=action(a["session_id"],"allowed")).json()["decision"]=="ALLOW"
    assert client.post("/v1/decisions",headers=auth,json=action(a["session_id"],"denied")).json()["reason_code"]=="BUDGET_EXHAUSTED"
    assert client.get(f"/v1/context/{a['session_id']}",headers=auth).json()["status"]=="active"
    assert configure_response(client,admin,a["agent_id"],policy_version=2,response_version=1).status_code==200


def test_response_and_audit_roll_back_together(environment,monkeypatch):
    client,admin,core=environment
    a,auth=register(client,admin,budget=1)
    configure_response(client,admin,a["agent_id"]).raise_for_status()
    client.post("/v1/decisions",headers=auth,json=action(a["session_id"],"used-credit")).raise_for_status()
    append=core.events.append
    def unavailable(c,**fields):
        if fields["event_type"]=="response.executed":
            raise sqlite3.OperationalError("synthetic response journal failure")
        return append(c,**fields)
    monkeypatch.setattr(core.events,"append",unavailable)
    r=client.post("/v1/decisions",headers=auth,json=action(a["session_id"],"response-store-failure"))
    assert r.status_code==503 and r.json()["error"]["decision"]=="DENY"
    assert client.get(f"/v1/context/{a['session_id']}",headers=auth).json()["status"]=="active"
    with core.db.read() as c:
        assert c.execute("SELECT COUNT(*) FROM response_actions").fetchone()[0]==0
        assert c.execute("SELECT COUNT(*) FROM soc_read_decisions WHERE request_id='response-store-failure'").fetchone()[0]==0
