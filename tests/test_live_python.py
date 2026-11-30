import asyncio
from demo_agents.client import AgentConnection
from demo_agents.python_sales import propose
from .conftest import register
from .live_support import live_server


def test_python_model_and_mcp_gateway_discount(tmp_path):
    async def exercise(connection, client, admin):
        name, args = await propose(connection, "discount SKU-100 10")
        assert name == "discount_apply" and args == {"sku":"SKU-100","percentage":10}
        pending = await connection.call(name, args, "live-discount")
        assert pending["decision"]["decision"] == "REQUIRE_APPROVAL"
        d = pending["decision"]
        assert not client.get("/admin/demo/catalogue", headers=admin).json()["executions"]
        client.post(f"/admin/decisions/{d['decision_id']}/approve", headers=admin,
                    json={"action_fingerprint":d["action_fingerprint"]}).raise_for_status()
        done = await connection.call(name, args, "live-discount")
        assert done["outcome"]["status"] == "SUCCEEDED"
        repeated = await connection.call(name, args, "live-discount")
        assert repeated["decision"]["replayed"] and repeated["outcome"] == done["outcome"]
        assert client.get("/admin/demo/catalogue", headers=admin).json()["executions"] == [{"name":"discount_apply","count":1}]
    with live_server(tmp_path) as (base, client, admin):
        a, _ = register(client, admin)
        asyncio.run(exercise(AgentConnection(base, a["session_id"], a["agent_token"]), client, admin))
