"""A second integration using the actual LangChain ChatOpenAI and Runnable interfaces."""
import argparse
import asyncio
import json
import os
from langchain_core.prompts import ChatPromptTemplate
from langchain_openai import ChatOpenAI
from openai import DefaultHttpx2Client, DefaultAsyncHttpx2Client
from .client import AgentConnection
from app.actions import TOOL_MODELS, tool_definition
from app.gateways.llm import FIXTURE_MODEL
from app.security import new_id


async def propose(connection: AgentConnection, task: str):
    available = await connection.tools()
    functions = []
    for tool in available:
        definition = tool_definition(tool.name)
        functions.append({"type":"function", "function":{"name":tool.name, "description":definition["description"],
                          "parameters":definition["schema"]}})
    # The base URL is already validated as loopback by AgentConnection.
    os.environ["LANGSMITH_TRACING"] = "false"
    os.environ["LANGCHAIN_TRACING_V2"] = "false"
    with DefaultHttpx2Client(trust_env=False, follow_redirects=False) as sync_client:
        async with DefaultAsyncHttpx2Client(trust_env=False, follow_redirects=False) as async_client:
            chat = ChatOpenAI(model=FIXTURE_MODEL, api_key=connection.token, base_url=f"{connection.base_url}/v1",
                default_headers={"X-SOC-Session":connection.session_id, "X-SOC-Request-ID":new_id()},
                max_tokens=128, max_retries=0, timeout=15, streaming=False, use_responses_api=False,
                http_client=sync_client, http_async_client=async_client)
            chain = ChatPromptTemplate.from_messages([("human", "{task}")]) | chat.bind_tools(functions)
            message = await chain.ainvoke({"task":task})
    if len(message.tool_calls) != 1:
        raise ValueError("Expected exactly one synthetic tool proposal")
    call = message.tool_calls[0]
    name = call["name"]
    if name not in TOOL_MODELS:
        raise ValueError("Unregistered tool proposal")
    return name, TOOL_MODELS[name].model_validate(call["args"]).model_dump()


async def run(connection, task, request_id=None):
    name, arguments = await propose(connection, task)
    return await connection.call(name, arguments, request_id or new_id())


def main():
    parser = argparse.ArgumentParser(description="Synthetic LangChain sales agent")
    parser.add_argument("task")
    args = parser.parse_args()
    connection = AgentConnection(os.getenv("SOC_BASE_URL", "http://127.0.0.1:8765"), os.environ["SOC_SESSION_ID"], os.environ["SOC_AGENT_TOKEN"])
    print(json.dumps(asyncio.run(run(connection,args.task)), indent=2))


if __name__ == "__main__":
    main()
