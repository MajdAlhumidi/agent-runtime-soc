"""Exercise opt-in provider paths with a local mock. No provider network call is made."""
import json
import secrets
from fastapi.testclient import TestClient
from app.config import Settings
from app.main import create_app
from app.gateways.llm import fixture_completion
from .conftest import action, policy, register
from .test_gateways import chat_body


def configured(tmp_path, *, analyst=False):
    return Settings(db_path=tmp_path/"configured.sqlite3", admin_key=secrets.token_urlsafe(32),
        upstream_url="https://example.invalid/v1/chat/completions", upstream_key=secrets.token_urlsafe(32),
        upstream_model="configured-fixture-model", enable_external_llm=not analyst, enable_external_analyst=analyst)


def test_configured_provider_reports_usage(tmp_path, monkeypatch):
    settings=configured(tmp_path)
    def provider(config, body):
        assert config.upstream_url==settings.upstream_url and body["model"]==settings.upstream_model
        reply=fixture_completion(body)
        reply["model"]=settings.upstream_model
        reply["usage"]={"prompt_tokens":12,"completion_tokens":7,"total_tokens":19}
        return reply
    monkeypatch.setattr("app.gateways.llm.bounded_upstream",provider)
    with TestClient(create_app(settings)) as client:
        admin={"Authorization":f"Bearer {settings.admin_key}"}
        manifest=policy()
        next(r for r in manifest["rules"] if r["kind"]=="llm")["targets"]=[settings.upstream_model]
        agent,auth=register(client,admin,agent_policy=manifest)
        body=chat_body();body["model"]=settings.upstream_model
        response=client.post("/v1/chat/completions",headers={**auth,"X-SOC-Session":agent["session_id"],"X-SOC-Request-ID":"configured-model"},json=body)
        assert response.status_code==200
        events=client.get("/admin/events",headers=admin).json()
        usage=next(e["details"] for e in events if e["event_type"]=="llm.outcome")
        assert usage["usage_source"]=="reported" and usage["input_tokens"]==12 and usage["output_tokens"]==7
        assert settings.upstream_key not in str(events)


def test_opt_in_analyst_validates_citations(tmp_path, monkeypatch):
    settings=configured(tmp_path,analyst=True)
    with TestClient(create_app(settings)) as client:
        admin={"Authorization":f"Bearer {settings.admin_key}"}
        a,auth=register(client,admin)
        client.post("/v1/decisions",headers=auth,json=action(a["session_id"],"analyst-review",sku="SKU-200")).raise_for_status()
        case=client.get("/admin/incidents",headers=admin).json()[0]
        url=f"/admin/incidents/{case['incident_id']}/summary"
        def model(config,body):
            facts=json.loads(body["messages"][1]["content"])
            assert facts and set(facts[0])=={"event_id","event_type","reason_code","explanation","confidence"}
            return {"choices":[{"message":{"content":json.dumps({"summary":"A policy decision denied an action.",
                "uncertainty":"Intent is not established.","citations":[facts[0]["event_id"]]})}}]}
        monkeypatch.setattr("app.analyst.bounded_upstream",model)
        summary=client.post(url,headers=admin,json={"external":True}).json()
        assert summary["source"]=="external_model" and summary["citations"]
        def unsupported(config,body):
            return {"choices":[{"message":{"content":json.dumps({"summary":"Unverified","uncertainty":"Unknown","citations":["unavailable-evidence"]})}}]}
        monkeypatch.setattr("app.analyst.bounded_upstream",unsupported)
        fallback=client.post(url,headers=admin,json={"external":True}).json()
        assert fallback["source"]=="offline_fallback" and fallback["citations"]==summary["citations"]
