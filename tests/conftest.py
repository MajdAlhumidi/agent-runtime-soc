import secrets
import pytest
from fastapi.testclient import TestClient
from app.config import Settings
from app.crypto import DataKeys
from app.storage.sqlite import insert_keys
from app.main import create_app


def policy(*, lookup_targets=None, cost=1):
    return {"rules": [
        {"kind": "tool", "name": "catalog_lookup", "targets": lookup_targets or ["SKU-100"], "tasks": ["sales"], "cost_units": cost},
        {"kind": "tool", "name": "discount_apply", "targets": ["SKU-100"], "tasks": ["sales"], "cost_units": 3, "require_approval": True},
        {"kind": "llm", "name": "chat_completions", "targets": ["soc-fixture-sales"], "tasks": ["sales"], "cost_units": 1},
        {"kind": "memory", "name": "memory_read", "targets": ["demo_memory"], "tasks": ["sales"]},
        {"kind": "memory", "name": "memory_write", "targets": ["demo_memory"], "tasks": ["sales"]},
    ]}


@pytest.fixture
def environment(tmp_path):
    settings = Settings(db_path=tmp_path / "test.sqlite3", admin_key=secrets.token_urlsafe(32))
    app = create_app(settings)
    with TestClient(app) as client:
        yield client, {"Authorization": f"Bearer {settings.admin_key}"}, app.state.core


def register(client, admin, *, budget=50000, agent_policy=None, name="Fixture sales agent", framework="python"):
    r = client.post("/admin/agents", headers=admin, json={"name": name, "framework": framework, "integrations": ["mcp_stdio","llm_proxy","runtime_sdk"],
                    "policy": agent_policy or policy()})
    assert r.status_code == 201, r.text
    agent = r.json()
    session = client.post("/admin/sessions", headers=admin, json={"agent_id": agent["agent_id"], "approved_task": "sales", "budget_limit": budget})
    assert session.status_code == 201, session.text
    agent.update(session.json())
    return agent, {"Authorization": f"Bearer {agent['agent_token']}"}


def action(session_id, request_id, name="catalog_lookup", sku="SKU-100", **arguments):
    return {"session_id": session_id, "request_id": request_id, "kind": "tool", "name": name,
            "target": sku, "arguments": {"sku": sku, **arguments}}


def fixture_tenant_key(connection, provider, tenant):
    insert_keys(connection, DataKeys.generate().wrap(provider, tenant, "local-1"))
