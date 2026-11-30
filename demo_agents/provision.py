from .client import AgentConnection


def demo_policy():
    common = {"tasks":["sales"]}
    return {"rules":[
        {**common,"kind":"tool","name":"catalog_lookup","targets":["SKU-100","SKU-200"],"cost_units":1},
        {**common,"kind":"tool","name":"discount_apply","targets":["SKU-100"],"cost_units":3,"require_approval":True},
        {**common,"kind":"llm","name":"chat_completions","targets":["soc-fixture-sales"],"cost_units":1},
        {**common,"kind":"memory","name":"memory_read","targets":["demo_memory"],"cost_units":1},
        {**common,"kind":"memory","name":"memory_write","targets":["demo_memory"],"cost_units":1},
    ]}


def provision(client, admin_headers, base, name, framework, budget=50000, policy=None):
    registration = client.post("/admin/agents", headers=admin_headers, json={"name":name,"framework":framework,
        "integrations":["llm_proxy","mcp_stdio","runtime_sdk"],"policy":policy or demo_policy()})
    registration.raise_for_status()
    agent = registration.json()
    session = client.post("/admin/sessions", headers=admin_headers, json={"agent_id":agent["agent_id"],
                "approved_task":"sales","budget_limit":budget})
    session.raise_for_status()
    return AgentConnection(base, session.json()["session_id"], agent["agent_token"])
