import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
import httpx
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from app.actions import TOOL_MODELS
from app.security import local_url, new_id


@dataclass(frozen=True)
class AgentConnection:
    base_url: str
    session_id: str
    token: str = field(repr=False)

    def __post_init__(self):
        local_url(self.base_url)

    def headers(self, request_id=None):
        return {"Authorization": f"Bearer {self.token}", "X-SOC-Session": self.session_id,
                "X-SOC-Request-ID": request_id or new_id()}

    async def tools(self):
        params = self._mcp_params()
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                return (await session.list_tools()).tools

    def _mcp_params(self):
        return StdioServerParameters(command=sys.executable, args=["-m", "app.gateways.mcp_stdio"],
            cwd=str(Path(__file__).resolve().parents[1]), env={"SOC_BASE_URL": self.base_url,
                "SOC_SESSION_ID": self.session_id, "SOC_AGENT_TOKEN": self.token})

    async def call(self, name, arguments, request_id):
        if name not in TOOL_MODELS:
            raise ValueError("Only the local synthetic demo tools are supported")
        validated = TOOL_MODELS[name].model_validate(arguments).model_dump()
        async with stdio_client(self._mcp_params()) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                result = await session.call_tool(name, {**validated, "request_id": request_id})
                if result.isError:
                    return {"error": {"code": "MCP_CALL_FAILED"}}
                texts = [item.text for item in result.content if item.type == "text"]
                if len(texts) != 1:
                    return {"error": {"code": "MCP_RESPONSE_INVALID"}}
                return json.loads(texts[0])

    async def model(self, body, request_id):
        async with httpx.AsyncClient(base_url=self.base_url, headers=self.headers(request_id), trust_env=False, timeout=20) as client:
            response = await client.post("/v1/chat/completions", json=body)
            response.raise_for_status()
            return response.json()
