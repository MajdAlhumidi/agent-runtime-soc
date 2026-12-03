"""Synthetic credential-shaped content and local durability verification."""
import json
import sqlite3
import pytest
from fastapi.testclient import TestClient
from app.audit import verify_journal
from app.db import Database, SCHEMA, StoreUnavailable
from app.events import EventCollector
from app.main import create_app
from app.security import issue_key, canonical_json, now, new_id
from scripts.backup_sqlite import backup_database, verify_database
from .conftest import action, policy, register
from .test_gateways import chat_body
from .test_configured_inference import configured


def test_recognized_content_is_blocked_before_cost_or_storage(environment,monkeypatch):
    client,admin,core=environment
    a,auth=register(client,admin)
    _,fixture,_=issue_key()  # Not registered or usable as a credential.
    sid=a["session_id"]
    body=chat_body()
    body["messages"]=[{"role":"user","content":fixture}]
    def should_not_infer(*args,**kwargs):
        pytest.fail("Content guard must run before inference")
    monkeypatch.setattr("app.gateways.llm.fixture_completion",should_not_infer)
    r=client.post("/v1/chat/completions",headers={**auth,"X-SOC-Session":sid,"X-SOC-Request-ID":"guard-input"},json=body)
    assert r.status_code==403 and r.json()["error"]["code"]=="SENSITIVE_CONTENT_BLOCKED"
    memory=client.post("/v1/memory/write",headers=auth,json={"session_id":sid,"request_id":"guard-write","key":"demo-note","value":fixture}).json()
    assert memory["decision"]["decision"]=="DENY" and memory["outcome"] is None
    assert client.get(f"/v1/context/{sid}",headers=auth).json()["budget_used"]==0
    with core.db.read() as c:
        assert c.execute("SELECT COUNT(*) FROM memory_entries").fetchone()[0]==0
        assert c.execute("SELECT COUNT(*) FROM outcomes").fetchone()[0]==0
    events=client.get("/admin/events",headers=admin).json()
    guarded=[e for e in events if e["event_type"]=="data.guard_blocked"]
    assert len(guarded)==2 and all(e["details"]["categories"]==["soc_credential"] for e in guarded)
    assert fixture not in str(events)+str(client.get("/admin/decisions",headers=admin).json())
    assert fixture not in client.get("/admin/export.ndjson",headers=admin).text
    assert client.get("/admin/posture",headers=admin).json()["summary"]["content_blocks"]==2
    assert client.get(f"/v1/context/{sid}",headers=auth).json()["status"]=="active"


def test_model_output_withheld_but_confirmed_execution_preserved(tmp_path,monkeypatch):
    settings=configured(tmp_path)
    _,fixture,_=issue_key()
    def provider(config,body):
        return {"choices":[{"message":{"role":"assistant","content":fixture}}],
                "usage":{"prompt_tokens":10,"completion_tokens":8}}
    monkeypatch.setattr("app.gateways.llm.bounded_upstream",provider)
    with TestClient(create_app(settings)) as client:
        admin={"Authorization":f"Bearer {settings.admin_key}"}
        manifest=policy()
        next(r for r in manifest["rules"] if r["kind"]=="llm")["targets"]=[settings.upstream_model]
        a,auth=register(client,admin,agent_policy=manifest)
        body=chat_body();body["model"]=settings.upstream_model
        r=client.post("/v1/chat/completions",headers={**auth,"X-SOC-Session":a["session_id"],"X-SOC-Request-ID":"output-guard"},json=body)
        assert r.status_code==403 and fixture not in r.text
        events=client.get("/admin/events",headers=admin).json()
        outcome=next(e for e in events if e["event_type"]=="llm.outcome")
        assert outcome["details"]["status"]=="SUCCEEDED" and outcome["details"]["release_status"]=="withheld"
        assert outcome["details"]["dlp_signal"]=="BLOCKED" and outcome["details"]["usage_source"]=="reported"
        assert outcome["details"]["output_tokens"]==8
        assert fixture not in str(events)


def test_model_result_not_released_after_containment(tmp_path,monkeypatch):
    settings=configured(tmp_path)
    app=create_app(settings)
    with TestClient(app) as client:
        admin={"Authorization":f"Bearer {settings.admin_key}"}
        manifest=policy()
        next(r for r in manifest["rules"] if r["kind"]=="llm")["targets"]=[settings.upstream_model]
        a,auth=register(client,admin,agent_policy=manifest)
        operator=app.state.core.authenticate_admin(admin["Authorization"])
        def provider(config,body):
            # Simulate an authorized operator decision while an approved fixture is in flight.
            app.state.core.change_session(a["session_id"],"frozen",operator)
            return {"choices":[{"message":{"role":"assistant","content":"fixture result"}}]}
        monkeypatch.setattr("app.gateways.llm.bounded_upstream",provider)
        body=chat_body();body["model"]=settings.upstream_model
        r=client.post("/v1/chat/completions",headers={**auth,"X-SOC-Session":a["session_id"],"X-SOC-Request-ID":"in-flight-fixture"},json=body)
        assert r.status_code==403 and r.json()["error"]["code"]=="MODEL_RESULT_CONTEXT_CHANGED"
        outcome=next(e for e in client.get("/admin/events",headers=admin).json() if e["event_type"]=="llm.outcome")
        assert outcome["details"]["status"]=="SUCCEEDED" and outcome["details"]["release_status"]=="withheld"


def test_legacy_memory_output_is_guarded(environment):
    client,admin,core=environment
    a,auth=register(client,admin)
    _,fixture,_=issue_key()
    with core.db.write() as c:
        c.execute("""INSERT INTO memory_entries(agent_id,session_id,namespace,item_key,value,classification,provenance_id,updated_at)
                  VALUES(?,?,soc_seal('default','memory_entries','namespace',?),
                    soc_seal('default','memory_entries','item_key',?),soc_seal('default','memory_entries','value',?),?,?,?)""",(a["agent_id"],a["session_id"],"demo_memory",
            "legacy-demo",fixture,"synthetic",new_id(),now()))
    result=client.post("/v1/memory/read",headers=auth,json={"session_id":a["session_id"],"request_id":"legacy-read","key":"legacy-demo"}).json()
    assert result["outcome"]["dlp_signal"]=="BLOCKED" and result["outcome"]["release_status"]=="withheld"
    assert result["result"] is None and fixture not in str(result)
    assert fixture not in str(client.get("/admin/events",headers=admin).json())


def test_local_chain_and_verified_online_backup(environment,tmp_path):
    client,admin,core=environment
    a,auth=register(client,admin)
    client.post("/v1/decisions",headers=auth,json=action(a["session_id"],"journal-check")).raise_for_status()
    check=client.get("/admin/audit/verify",headers=admin).json()
    assert check["status"]=="verified" and check["checked_events"]>=4 and check["baseline_seq"]==0
    target=tmp_path/"verified-backup.sqlite3"
    copied=backup_database(core.db.path,target)
    assert copied["verified"] and copied["head_digest"]==check["head_digest"]
    assert verify_database(target, key_provider=core.db.key_provider)["verified"]
    with pytest.raises(FileExistsError):
        backup_database(core.db.path,target)
    assert verify_database(target, key_provider=core.db.key_provider)["verified"]
    with pytest.raises(ValueError):
        backup_database(core.db.path,core.db.path)


def test_chain_detects_inconsistent_fixture_and_denies_new_record(environment):
    client,admin,core=environment
    a,auth=register(client,admin,budget=5)
    # Controlled accidental-damage fixture: no deployed or external target.
    with core.db.write() as c:
        latest=c.execute("SELECT MAX(seq) FROM events").fetchone()[0]
        c.execute("UPDATE events SET payload=soc_seal(tenant_id,'events','payload',?) WHERE seq=?",(canonical_json({"fixture":"inconsistent journal record"}),latest))
    denied=client.post("/v1/decisions",headers=auth,json=action(a["session_id"],"journal-unavailable"))
    assert denied.status_code==503
    check=client.get("/admin/audit/verify",headers=admin).json()
    assert check["status"]=="failed" and check["first_inconsistent_seq"]==latest and check["writes_blocked"]
    assert client.get("/health").json()["status"]=="degraded"
    with core.db.read() as c:
        assert c.execute("SELECT budget_used FROM sessions WHERE session_id=?",(a["session_id"],)).fetchone()[0]==0
    with pytest.raises(StoreUnavailable):
        Database(core.db.path).initialize()


def test_full_verification_latches_older_integrity_failure(environment):
    client,admin,core=environment
    a,auth=register(client,admin,budget=5)
    # A prior fixture record is inconsistent while the newest checkpoint remains intact.
    with core.db.write() as c:
        first=c.execute("SELECT seq,payload FROM soc_read_events ORDER BY seq LIMIT 1").fetchone()
        changed=json.loads(first["payload"]);changed["details"]={"fixture":"changed metadata"}
        c.execute("UPDATE events SET payload=soc_seal(tenant_id,'events','payload',?) WHERE seq=?",(canonical_json(changed),first["seq"]))
    check=client.get("/admin/audit/verify",headers=admin).json()
    assert check["status"]=="failed" and check["writes_blocked"]
    assert client.get("/admin/posture",headers=admin).json()["journal"]["status"]=="needs_attention"
    assert client.post("/v1/decisions",headers=auth,json=action(a["session_id"],"latched-storage")).status_code==503


def test_analyst_withholds_credential_categories_and_audits_before_inference(tmp_path,monkeypatch):
    settings=configured(tmp_path,analyst=True)
    app=create_app(settings)
    _,fixture,_=issue_key(prefix="opk_")
    calls=[]
    def provider(config,body):
        calls.append(True)
        facts=json.loads(body["messages"][1]["content"])
        return {"choices":[{"message":{"content":json.dumps({"summary":fixture,"uncertainty":"Unverified.","citations":[facts[0]["event_id"]]})}}]}
    monkeypatch.setattr("app.analyst.bounded_upstream",provider)
    with TestClient(app) as client:
        admin={"Authorization":f"Bearer {settings.admin_key}"}
        a,auth=register(client,admin)
        client.post("/v1/decisions",headers=auth,json=action(a["session_id"],"analyst-fixture-review",sku="SKU-200")).raise_for_status()
        incident=client.get("/admin/incidents",headers=admin).json()[0]
        url=f"/admin/incidents/{incident['incident_id']}/summary"
        append=app.state.core.events.append
        def unavailable(c,**fields):
            if fields["event_type"]=="analyst.summary_started":
                raise sqlite3.OperationalError("synthetic preflight store failure")
            return append(c,**fields)
        monkeypatch.setattr(app.state.core.events,"append",unavailable)
        assert client.post(url,headers=admin,json={"external":True}).status_code==503 and not calls
        monkeypatch.setattr(app.state.core.events,"append",append)
        result=client.post(url,headers=admin,json={"external":True}).json()
        assert result["source"]=="offline_fallback" and len(calls)==1
        assert fixture not in str(result)+str(client.get("/admin/events",headers=admin).json())


def test_existing_v1_records_are_baselined_without_rewrite(tmp_path):
    path=tmp_path/"legacy.sqlite3"
    payload=canonical_json({"schema_version":1,"event_id":"v1-synthetic-event","occurred_at":1.0,"event_type":"agent.registered",
        "source":"registry","actor_type":"operator","agent_id":None,"session_id":None,"task_id":None,"request_id":None,
        "decision_id":None,"policy_version":None,"decision":None,"reason_code":None,"details":{}})
    with sqlite3.connect(path) as c:
        c.executescript(SCHEMA.split("CREATE TABLE IF NOT EXISTS operator_credentials")[0])
        c.execute("INSERT INTO events(event_id,occurred_at,event_type,payload) VALUES(?,?,?,?)",("v1-synthetic-event",1.0,"agent.registered",payload))
    db=Database(path);db.initialize()
    with db.write() as c:
        assert c.execute("SELECT payload FROM soc_read_events WHERE seq=1").fetchone()[0]==payload
        EventCollector.append(c,event_type="session.created",source="registry",actor_type="operator",actor_id="bootstrap")
        verified=verify_journal(c)
        assert verified["status"]=="verified" and verified["baseline_seq"]==1 and verified["checked_events"]==2
