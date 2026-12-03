"""Explicit, bounded adapters and normalized action arguments."""
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, JsonValue, model_validator
from .schemas import ActionRequest, CatalogueArgs, DiscountArgs, MemoryArgs, Identifier, PolicyManifest, PolicyRule
from .security import canonical_json


STORE_CATALOG_LOOKUP = "store_catalog_lookup"
FIXTURE_MODEL = "soc-fixture-sales"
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


def normalize_action(action: ActionRequest) -> ActionRequest:
    if action.kind == "tool":
        model = TOOL_MODELS.get(action.name)
        if model is None:
            raise ValueError("Unsupported tool")
        args = model.model_validate(action.arguments).model_dump()
        if args["sku"] != action.target:
            raise ValueError("Target must match the validated SKU")
    elif action.kind == "memory":
        if action.name not in {"memory_read", "memory_write"} or action.target != "demo_memory":
            raise ValueError("Unsupported memory operation")
        args = MemoryArgs.model_validate(action.arguments).model_dump(exclude_none=True)
        if (action.name == "memory_write") != ("value" in args):
            raise ValueError("Memory write requires a value; read accepts only a key")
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
