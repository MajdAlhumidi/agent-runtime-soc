"""Explicit, bounded adapters and normalized action arguments."""
import re
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, JsonValue, model_validator
from .schemas import ActionRequest, CatalogueArgs, DiscountArgs, MemoryArgs, Identifier, PolicyManifest, PolicyRule
from .delegation import MEMORY_SCOPES, MEMORY_TARGET
from .security import canonical_json


STORE_CATALOG_LOOKUP = "store_catalog_lookup"
FIXTURE_MODEL = "soc-fixture-sales"
MCP_PREFIX = "mcp."
MCP_SERVER_ID_PATTERN = r"[a-z][a-z0-9-]{0,23}"
MCP_REMOTE_NAME_PATTERN = r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,47}"
MCP_MAX_ARGUMENT_BYTES = 16_384


def is_mcp_tool(name):
    return name.startswith(MCP_PREFIX)


def mcp_route(name):
    parts = name.split(".", 2)
    if (len(parts) == 3 and parts[0] == "mcp" and re.fullmatch(MCP_SERVER_ID_PATTERN, parts[1])
            and re.fullmatch(MCP_REMOTE_NAME_PATTERN, parts[2])):
        return parts[1], parts[2]
    return None


def tool_destination(settings, name):
    if name == STORE_CATALOG_LOOKUP:
        return settings.catalogue_url
    route = mcp_route(name)
    return settings.mcp_endpoints.get(route[0]) if route is not None else None


def bound_json(value, *, max_depth, max_nodes):
    pending = [(value, 0)]
    visited = 0
    while pending:
        current, depth = pending.pop()
        visited += 1
        if depth > max_depth or visited > max_nodes:
            raise ValueError("JSON structure is too large")
        if isinstance(current, dict):
            for key in current:
                key.encode("utf-8")
            pending.extend((item, depth + 1) for item in current.values())
        elif isinstance(current, list):
            pending.extend((item, depth + 1) for item in current)
        elif isinstance(current, str):
            current.encode("utf-8")


TOOL_MODELS = {
    "catalog_lookup": CatalogueArgs,
    "discount_apply": DiscountArgs,
    STORE_CATALOG_LOOKUP: CatalogueArgs,
}
TOOL_DESCRIPTIONS = {
    "catalog_lookup": "Read a synthetic catalogue item.",
    STORE_CATALOG_LOOKUP: "Read a store catalogue item by SKU.",
    "discount_apply": "Apply a discount to a synthetic catalogue item; operator approval may be required.",
}


def tool_definition(name: str, *, mcp: bool = False):
    schema = TOOL_MODELS[name].model_json_schema()
    if mcp:
        schema["properties"]["request_id"] = {"type": "string", "description": "Stable operation identifier for retries", "maxLength": 80}
        schema["required"] = [*schema.get("required", []), "request_id"]
    return {"name": name, "description": TOOL_DESCRIPTIONS[name], "schema": schema}


class ChatMessage(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)
    role: Literal["system", "user", "assistant", "tool", "developer"]
    content: str | None = Field(default=None, max_length=32000)
    name: Identifier | None = None
    tool_call_id: Identifier | None = None
    tool_calls: list[dict[str, JsonValue]] | None = Field(default=None, max_length=8)


class ChatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)
    model: Identifier
    messages: list[ChatMessage] = Field(min_length=1, max_length=32)
    tools: list[dict[str, JsonValue]] | None = Field(default=None, max_length=2)
    max_tokens: int | None = Field(default=None, strict=True, ge=1, le=512)
    max_completion_tokens: int | None = Field(default=None, strict=True, ge=1, le=512)
    stream: Literal[False] = False
    temperature: float | None = Field(default=None, ge=0, le=2)
    tool_choice: Literal["auto", "none", "required"] | None = None
    n: Literal[1] = 1
    parallel_tool_calls: bool | None = None

    @model_validator(mode="after")
    def validate_request(self):
        if self.max_tokens is not None and self.max_completion_tokens is not None:
            raise ValueError("Specify one output token limit")
        if len(canonical_json(self.model_dump(exclude_none=True)).encode("utf-8")) > 65536:
            raise ValueError("Completion request is too large")
        names = []
        for tool in self.tools or []:
            function = tool.get("function")
            if tool.get("type") != "function" or not isinstance(function, dict):
                raise ValueError("Unsupported tool definition")
            name = function.get("name")
            if not isinstance(name, str) or name not in TOOL_MODELS or name in names:
                raise ValueError("Only registered tools are supported")
            names.append(name)
        return self

    def normalized(self):
        body = self.model_dump(exclude_none=True, exclude={"max_completion_tokens", "tools"})
        body["max_tokens"] = self.max_tokens or self.max_completion_tokens or 128
        if self.tools:
            body["tools"] = [{"type": "function", "function": {
                "name": item["function"]["name"],
                "description": TOOL_DESCRIPTIONS[item["function"]["name"]],
                "parameters": TOOL_MODELS[item["function"]["name"]].model_json_schema(),
            }} for item in self.tools]
        return body


def normalize_action(action: ActionRequest, *, mcp_validator=None) -> ActionRequest:
    if action.kind == "tool" and is_mcp_tool(action.name):
        route = mcp_route(action.name)
        args = action.arguments
        if route is None or action.target != route[0] or mcp_validator is None or "request_id" in args:
            raise ValueError("Unverified MCP action")
        bound_json(args, max_depth=8, max_nodes=512)
        if (len(canonical_json(args).encode("utf-8")) > MCP_MAX_ARGUMENT_BYTES
                or not mcp_validator.is_valid(args)):
            raise ValueError("Invalid pinned MCP arguments")
    elif action.kind == "tool":
        model = TOOL_MODELS.get(action.name)
        if model is None:
            raise ValueError("Unsupported tool")
        args = model.model_validate(action.arguments).model_dump()
        if args["sku"] != action.target:
            raise ValueError("Target must match the validated SKU")
    elif action.kind == "memory":
        if action.name not in MEMORY_SCOPES or action.target != MEMORY_TARGET:
            raise ValueError("Unsupported memory operation")
        args = MemoryArgs.model_validate(action.arguments).model_dump(exclude_none=True)
        action_keys = set(args) - {"key"}
        if (action.name == "memory_write" and "value" not in action_keys
                or action.name == "memory_read" and action_keys
                or action.name == "memory_delete" and action_keys != {"if_revision"}):
            raise ValueError("Invalid memory operation arguments")
        if "value" in args:
            args["value"].encode("utf-8")
    elif action.kind == "llm":
        if action.name != "chat_completions" or set(action.arguments) != {"body"}:
            raise ValueError("Unsupported completion operation")
        chat = ChatRequest.model_validate(action.arguments["body"])
        if chat.model != action.target:
            raise ValueError("Target must match the configured model")
        args = {"body": chat.normalized()}
    else:
        raise ValueError("Unsupported action")
    return action.model_copy(update={"arguments": args})


def match_policy_rule(manifest: PolicyManifest, approved_task: str, *, kind: str, name: str, target: str) -> PolicyRule | None:
    return next((rule for rule in manifest.rules if rule.kind == kind and rule.name == name
                 and target in rule.targets and approved_task in rule.tasks), None)


def action_cost(action: ActionRequest, base_units: int) -> int:
    if action.kind == "llm":
        body = action.arguments["body"]
        # Internal credits: bytes of the normalized request plus requested maximum output.
        # These are deliberately separate from provider token counts and invoice amounts.
        return base_units + len(canonical_json(body).encode("utf-8")) + body["max_tokens"]
    return base_units


def review_details(action: ActionRequest):
    if action.kind == "tool":
        # Tool arguments use explicit schemas and exclude upstream credentials.
        return dict(action.arguments)
    if action.kind == "memory":
        value = action.arguments.get("value", "")
        return {"classification": "demo_unverified", "content_bytes": len(value.encode("utf-8"))}
    return {"model": action.target, "request_bytes": len(canonical_json(action.arguments).encode("utf-8"))}
