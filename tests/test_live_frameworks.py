import asyncio
from demo_agents.client import AgentConnection
from demo_agents.langchain_sales import run as run_langchain
from demo_agents.python_sales import run as run_python
from runtime_sdk import RuntimeClient
from .conftest import register
from .live_support import live_server


def test_two_frameworks_and_runtime_sdk_share_one_service(tmp_path):
    with live_server(tmp_path) as (base, client, admin):
        a, _ = register(client, admin, name="Custom Python")
        b, _ = register(client, admin, name="LangChain", framework="langchain")
        py = AgentConnection(base, a["session_id"], a["agent_token"])
        lc = AgentConnection(base, b["session_id"], b["agent_token"])
        async def exercise():
            first = await run_python(py, "lookup SKU-100", "python-e2e")
            second = await run_langchain(lc, "lookup SKU-100", "langchain-e2e")
            assert first["outcome"]["status"] == second["outcome"]["status"] == "SUCCEEDED"
        asyncio.run(exercise())
        with RuntimeClient(base_url=base, agent_token=b["agent_token"], session_id=b["session_id"]) as runtime:
            assert runtime.write_memory("demo-context", "synthetic session memory")["outcome"]["status"] == "SUCCEEDED"
            assert runtime.read_memory("demo-context")["result"]["value"] == "synthetic session memory"
            runtime.observe("local_tool", "completed", byte_count=22)
        agents = client.get("/admin/agents", headers=admin).json()
        assert len(agents) == 2
        assert all({"llm_gateway","tool_gateway"} <= set(agent["observed_paths"]) for agent in agents)
        assert any("memory_adapter" in agent["observed_paths"] for agent in agents)
