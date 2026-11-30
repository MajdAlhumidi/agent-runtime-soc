import argparse
import asyncio
import json
import os
from .client import AgentConnection
from app.actions import tool_definition
from app.gateways.llm import FIXTURE_MODEL
from app.security import new_id


async def propose(connection: AgentConnection, task: str):
    tools = await connection.tools()
    functions = []
    for tool in tools:
        definition = tool_definition(tool.name)
        functions.append({"type":"function", "function":{"name":tool.name, "description":definition["description"],
                          "parameters":definition["schema"]}})
    reply = await connection.model({"model":FIXTURE_MODEL, "messages":[{"role":"user", "content":task}],
                                    "tools":functions, "max_tokens":128}, new_id())
    calls = reply["choices"][0]["message"].get("tool_calls", [])
    if len(calls) != 1:
        raise ValueError("The fixture must propose exactly one supported tool")
    call = calls[0]["function"]
    return call["name"], json.loads(call["arguments"])


async def run(connection, task, request_id=None):
    name, args = await propose(connection, task)
    return await connection.call(name, args, request_id or new_id())


def main():
    parser = argparse.ArgumentParser(description="Synthetic Python sales agent")
    parser.add_argument("task", help='Use "lookup SKU-100" or "discount SKU-100 10"')
    args = parser.parse_args()
    connection = AgentConnection(os.getenv("SOC_BASE_URL", "http://127.0.0.1:8765"), os.environ["SOC_SESSION_ID"], os.environ["SOC_AGENT_TOKEN"])
    print(json.dumps(asyncio.run(run(connection, args.task)), indent=2))


if __name__ == "__main__":
    main()
