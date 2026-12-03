"""Defensive role, rotation and staged policy tests using local synthetic agents."""
import sqlite3
from .conftest import action, policy, register


def issue(client, admin, role, label=None):
    result = client.post("/admin/operators", headers=admin, json={"label":label or f"fixture-{role}","role":role})
    assert result.status_code == 201
    data = result.json()
    return data, {"Authorization":f"Bearer {data['operator_token']}"}


def test_scoped_operator_permissions_and_audit(environment):
    client, admin, core = environment
    a, auth = register(client, admin)
    viewer, view = issue(client, admin, "viewer")
    analyst, analyze = issue(client, admin, "analyst")
    responder, respond = issue(client, admin, "responder")
    assert client.get("/admin/me", headers=admin).json()["bootstrap"] is True
    assert client.get("/admin/me", headers=view).json()["capabilities"] == ["read"]
    assert client.get("/admin/posture",headers=view).status_code==200
    assert client.get("/admin/operators",headers=view).status_code==403
    assert client.post("/admin/operators",headers=view,json={"label":"fixture-other","role":"viewer"}).status_code==403
    assert client.put(f"/admin/agents/{a['agent_id']}/policy",headers=analyze,json=policy()).status_code==403
    state_url=f"/admin/sessions/{a['session_id']}/state"
    assert client.post(state_url,headers=analyze,json={"state":"frozen"}).status_code==403
    assert client.post(state_url,headers=respond,json={"state":"frozen"}).status_code==200
    assert client.post(state_url,headers=respond,json={"state":"active"}).status_code==200
    pending=client.post("/v1/decisions",headers=auth,json=action(a["session_id"],"role-review","discount_apply",percentage=6)).json()
    approve=f"/admin/decisions/{pending['decision_id']}/approve"
    body={"action_fingerprint":pending["action_fingerprint"]}
    assert client.post(approve,headers=analyze,json=body).status_code==403
    assert client.post(approve,headers=respond,json=body).status_code==200
    assert client.get(f"/v1/context/{a['session_id']}",headers=respond).status_code==401
    assert client.get("/admin/me",headers=auth).status_code==401
    events=client.get("/admin/events",headers=admin).json()
    grant=next(e for e in events if e["event_type"]=="approval.granted")
    assert grant["actor_id"]==responder["operator_id"]
    rejected=[e for e in events if e["reason_code"]=="OPERATOR_PERMISSION_REQUIRED"]
    assert rejected and all(e["actor_id"] in {viewer["operator_id"],analyst["operator_id"]} for e in rejected)
    assert all(e["actor_id"] is None for e in events if e["actor_type"]=="unauthenticated")
    registry=client.get("/admin/operators",headers=admin).json()
    assert all("secret_digest" not in row for row in registry)
    for issued in (viewer,analyst,responder):
        assert issued["operator_token"] not in str(events)+str(registry)
    with core.db.read() as c:
        assert all(len(row[0])==64 for row in c.execute("SELECT secret_digest FROM soc_read_operator_credentials"))


def test_operator_revocation_expiry_and_recheck(environment):
    client,admin,core=environment
    a,_=register(client,admin)
    operator,auth=issue(client,admin,"responder")
    principal=core.authenticate_admin(auth["Authorization"])
    assert client.post(f"/admin/operators/{operator['operator_id']}/revoke",headers=admin,json={}).status_code==200
    assert client.get("/admin/me",headers=auth).status_code==401
    assert client.get("/admin/stream?once=true",headers=auth).status_code==401
    from app.errors import SocError
    import pytest
    with pytest.raises(SocError) as error:
        core.change_session(a["session_id"],"frozen",principal)
    assert error.value.code=="AUTH_REQUIRED"
    expiring,auth=issue(client,admin,"viewer","fixture-expiry")
    with core.db.write() as c:
        c.execute("UPDATE operator_credentials SET expires_at=0 WHERE operator_id=?",(expiring["operator_id"],))
    assert client.get("/admin/posture",headers=auth).status_code==401


def test_agent_rotation_is_atomic_and_one_time(environment,monkeypatch):
    client,admin,core=environment
    a,old=register(client,admin)
    url=f"/admin/credentials/{a['key_id']}/rotate"
    append=core.events.append
    def unavailable(c, **fields):
        if fields["event_type"]=="credential.rotated":
            raise sqlite3.OperationalError("synthetic persistence failure")
        return append(c,**fields)
    monkeypatch.setattr(core.events,"append",unavailable)
    assert client.post(url,headers=admin,json={}).status_code==503
    assert client.get(f"/v1/context/{a['session_id']}",headers=old).status_code==200
    monkeypatch.setattr(core.events,"append",append)
    created=client.post(url,headers=admin,json={})
    assert created.status_code==201
    replacement=created.json()
    assert replacement["revoked_key_id"]==a["key_id"] and replacement["key_id"]!=a["key_id"]
    assert client.get(f"/v1/context/{a['session_id']}",headers=old).status_code==401
    new={"Authorization":f"Bearer {replacement['agent_token']}"}
    assert client.get(f"/v1/context/{a['session_id']}",headers=new).json()["agent_id"]==a["agent_id"]
    listing=client.get(f"/admin/agents/{a['agent_id']}/credentials",headers=admin).json()
    assert {r["status"] for r in listing}=={"revoked","active"}
    assert len(listing)==2 and "secret_digest" not in str(listing)
    assert replacement["agent_token"] not in str(client.get("/admin/events",headers=admin).json())+str(listing)


def review_and_activate(client,owner,reviewer,change):
    url=f"/admin/policy-changes/{change['change_id']}"
    digest=change["candidate_digest"]
    reviewed=client.post(url+"/review",headers=reviewer,json={"candidate_digest":digest,"verdict":"approve"})
    assert reviewed.status_code==200 and reviewed.json()["state"]=="reviewed"
    activated=client.post(url+"/activate",headers=owner,json={"candidate_digest":digest})
    assert activated.status_code==200 and activated.json()["state"]=="activated"
    return activated.json()


def test_policy_draft_independent_review_activation_and_rollback(environment):
    client,admin,_=environment
    a,auth=register(client,admin,budget=20)
    reviewer,review=issue(client,admin,"analyst")
    agent=f"/admin/agents/{a['agent_id']}"
    pending=client.post("/v1/decisions",headers=auth,json=action(a["session_id"],"old-approval","discount_apply",percentage=7)).json()
    client.post(f"/admin/decisions/{pending['decision_id']}/approve",headers=admin,json={"action_fingerprint":pending["action_fingerprint"]}).raise_for_status()
    manifest=policy(cost=2)
    created=client.post(agent+"/policy-drafts",headers=admin,json={"expected_version":1,"policy":manifest})
    assert created.status_code==201
    draft=created.json()
    url=f"/admin/policy-changes/{draft['change_id']}"
    assert draft["state"]=="draft" and draft["validation"]["supported"]
    assert len(draft["rule_diff"])==1 and draft["rule_diff"][0]["change"]=="modified"
    assert draft["rule_diff"][0]["before"]["cost_units"]==1 and draft["rule_diff"][0]["after"]["cost_units"]==2
    assert client.get(f"/v1/context/{a['session_id']}",headers=auth).json()["policy_version"]==1
    assert client.post(url+"/activate",headers=admin,json={"candidate_digest":draft["candidate_digest"]}).status_code==409
    self_review=client.post(url+"/review",headers=admin,json={"candidate_digest":draft["candidate_digest"],"verdict":"approve"})
    assert self_review.status_code==409 and self_review.json()["error"]["code"]=="INDEPENDENT_REVIEW_REQUIRED"
    assert client.post(url+"/review",headers=review,json={"candidate_digest":"0"*64,"verdict":"approve"}).status_code==409
    activated=review_and_activate(client,admin,review,draft)
    assert activated["activated_version"]==2 and activated["reviewed_by"]==reviewer["operator_id"]
    changed=client.post("/v1/decisions",headers=auth,json=action(a["session_id"],"old-approval","discount_apply",percentage=7)).json()
    assert changed["decision"]=="DENY" and changed["reason_code"]=="POLICY_CHANGED"
    assert client.post("/v1/decisions",headers=auth,json=action(a["session_id"],"new-cost")).json()["cost_units"]==2
    rollback=client.post(agent+"/policy-rollbacks",headers=admin,json={"expected_version":2,"source_version":1}).json()
    assert rollback["state"]=="draft" and rollback["source_version"]==1
    assert review_and_activate(client,admin,review,rollback)["activated_version"]==3
    history=client.get(agent+"/policies",headers=admin).json()
    assert history["active_version"]==3 and [v["version"] for v in history["versions"]]==[3,2,1]
    assert history["versions"][0]["digest"]==history["versions"][2]["digest"]
    assert client.post("/v1/decisions",headers=auth,json=action(a["session_id"],"restored-cost")).json()["cost_units"]==1


def test_stale_and_unsupported_policy_change_rejected(environment):
    client,admin,_=environment
    a,_=register(client,admin)
    _,review=issue(client,admin,"analyst")
    url=f"/admin/agents/{a['agent_id']}"
    unsupported=policy()
    unsupported["rules"][0]["name"]="unregistered_adapter"
    assert client.post(url+"/policy-drafts",headers=admin,json={"expected_version":1,"policy":unsupported}).status_code==422
    draft=client.post(url+"/policy-drafts",headers=admin,json={"expected_version":1,"policy":policy()}).json()
    change=f"/admin/policy-changes/{draft['change_id']}"
    client.post(change+"/review",headers=review,json={"candidate_digest":draft["candidate_digest"],"verdict":"approve"}).raise_for_status()
    # Owner compatibility update invalidates the reviewed base revision.
    client.put(url+"/policy",headers=admin,json=policy(cost=3)).raise_for_status()
    result=client.post(change+"/activate",headers=admin,json={"candidate_digest":draft["candidate_digest"]})
    assert result.status_code==409 and result.json()["error"]["code"]=="POLICY_BASE_CHANGED"
    assert client.get(url+"/policies",headers=admin).json()["changes"][0]["stale"] is True
