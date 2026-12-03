"""MCP SDK stdio server: one authenticated SOC session per process."""
import asyncio
import json
import os
import httpx
from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import Tool, TextContent
from ..security import local_url


async def run():
    base = local_url(os.environ["SOC_BASE_URL"])
    key = os.environ["SOC_AGENT_TOKEN"]
    session_id = os.environ["SOC_SESSION_ID"]
    server = Server("agent-runtime-soc")
    async with httpx.AsyncClient(base_url=base, headers={"Authorization": f"Bearer {key}"}, timeout=20,
                                 trust_env=False, follow_redirects=False) as client:
        @server.list_tools()
        async def list_tools():
            try:
                response = await client.get("/v1/tools", params={"session_id": session_id})
                if response.status_code != 200:
                    return []
                return [Tool(name=item["name"], description=item["description"], inputSchema=item["schema"])
                        for item in response.json()]
            except (httpx.HTTPError, ValueError, KeyError, TypeError):
                return []

        # The HTTP gateway is authoritative for both built-in and pinned upstream schemas.
        # Its bridge field is removed before upstream validation or execution.
        @server.call_tool(validate_input=False)
        async def call_tool(name, arguments):
            arguments = dict(arguments or {})
            request_id = arguments.pop("request_id", None)
            try:
                response = await client.post("/v1/tools/call", json={"session_id": session_id, "request_id": request_id,
                                                                    "name": name, "arguments": arguments})
                payload = response.json()
            except (httpx.HTTPError, ValueError):
                payload = {"error": {"code": "GATEWAY_UNAVAILABLE_OR_OUTCOME_UNKNOWN"}}
            return [TextContent(type="text", text=json.dumps(payload, ensure_ascii=False))]

        async with stdio_server() as (receive, send):
            await server.run(receive, send, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(run())
