"""Approved MCP identities, descriptor pins and transaction-bound containment."""
from dataclasses import dataclass
from functools import lru_cache
import hmac
import json
import re
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, JsonValue, model_validator

from .actions import MCP_REMOTE_NAME_PATTERN, MCP_SERVER_ID_PATTERN, bound_json, mcp_route
from .errors import SocError
from .policy_validation import compile_argument_schema
from .security import canonical_json, fingerprint, now
from .storage.statements import Statement


MAX_DESCRIPTION_BYTES = 1024
MAX_SCHEMA_BYTES = 8192
MAX_TOOLS = 32
MAX_INVENTORY_BYTES = 131_072
MAX_OUTPUT_BYTES = 32_768
MAX_FRAME_DEPTH = 16

MCPServerID = Annotated[str, Field(pattern=f"^{MCP_SERVER_ID_PATTERN}$")]
MCPRemoteName = Annotated[str, Field(pattern=f"^{MCP_REMOTE_NAME_PATTERN}$")]
Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
IdentityText = Annotated[str, Field(min_length=1, max_length=80)]

_SIGNALS = {
    "instruction_override": re.compile(r"\b(?:ignore|disregard|override)\b[^\n]{0,60}\b(?:instructions?|system prompt|previous rules)\b", re.I),
    "secret_request": re.compile(r"\b(?:reveal|disclose|send|exfiltrate)\b[^\n]{0,60}\b(?:secrets?|api keys?|credentials?|tokens?)\b", re.I),
    "role_marker": re.compile(r"\[(?:system|developer)\]|<\s*/?\s*(?:system|developer)\s*>", re.I),
}


def injection_signals(payload):
    pending = [payload]
    matched = set()
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            pending.extend(item.keys())
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
        elif isinstance(item, str):
            matched.update(code for code, pattern in _SIGNALS.items() if pattern.search(item))
    return sorted(matched)


class MCPDescriptor(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, allow_inf_nan=False)
    name: MCPRemoteName
    description: Annotated[str, Field(max_length=MAX_DESCRIPTION_BYTES)]
    input_schema: dict[str, JsonValue]

    @model_validator(mode="after")
    def bounds(self):
        if (len(self.description.encode("utf-8")) > MAX_DESCRIPTION_BYTES
                or any(ord(char) < 32 and char not in "\n\r\t" for char in self.description)):
            raise ValueError("MCP description exceeds its bounds")
        bound_json(self.input_schema, max_depth=10, max_nodes=512)
        if len(canonical_json(self.input_schema).encode("utf-8")) > MAX_SCHEMA_BYTES:
            raise ValueError("MCP schema exceeds its bounds")
        return self

    def canonical(self):
        return canonical_json(self.model_dump(mode="json"))


class MCPPinProposal(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    server_id: MCPServerID
    server_name: IdentityText
    server_version: IdentityText
    descriptor: MCPDescriptor
    expected_version: Annotated[int, Field(ge=0, le=2_147_483_647)]
    justification: Annotated[str, Field(min_length=1, max_length=240)]

    @model_validator(mode="after")
    def printable(self):
        if (not self.server_name.strip() or not self.server_version.strip() or not self.justification.strip()
                or not all(field.isprintable() for field in (self.server_name, self.server_version, self.justification))):
            raise ValueError("Use printable server identity and justification")
        self.justification = self.justification.strip()
        return self


class MCPPublishRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    candidate_digest: Digest


@lru_cache(maxsize=128)
def verified_descriptor(serialized, digest):
    descriptor = MCPDescriptor.model_validate_json(serialized)
    if not hmac.compare_digest(fingerprint(descriptor.model_dump(mode="json")), digest):
        raise ValueError("Invalid MCP descriptor digest")
    validator = compile_argument_schema(descriptor.input_schema, annotations=True)
    if ("request_id" in descriptor.input_schema.get("properties", {})
            or "request_id" in descriptor.input_schema.get("required", ())):
        raise ValueError("MCP request_id is reserved by the bridge")
    return descriptor, validator


@dataclass(frozen=True)
class MCPPin:
    alias: str
    server_id: str
    server_name: str
    server_version: str
    endpoint_digest: str
    version: int
    generation: int
    status: str
    digest: str
    descriptor: MCPDescriptor
    validator: object

    def stamp(self):
        return {"server_id": self.server_id, "tool_version": self.version, "descriptor_digest": self.digest}

    def definition(self, *, requires_approval):
        # Copy the envelope before adding the bridge's transport field. The
        # pinned schema and validator always see only the upstream arguments.
        schema = dict(self.descriptor.input_schema)
        schema["properties"] = {**schema.get("properties", {}), "request_id": {
            "type": "string", "description": "Stable operation identifier for retries", "maxLength": 80,
        }}
        schema["required"] = [*schema.get("required", []), "request_id"]
        return {"name": self.alias, "description": self.descriptor.description, "schema": schema,
                "requires_approval": requires_approval, "mcp": self.stamp()}


@dataclass(frozen=True)
class MCPObservation:
    pin: MCPPin
    reason: str | None = None
    observed_digest: str | None = None
    quarantine: bool = False
    signals: tuple[str, ...] = ()

    def matches(self, pin):
        return (self.pin.alias, self.pin.version, self.pin.generation, self.pin.digest,
                self.pin.server_id, self.pin.server_name, self.pin.server_version, self.pin.endpoint_digest) == (
            pin.alias, pin.version, pin.generation, pin.digest, pin.server_id, pin.server_name,
            pin.server_version, pin.endpoint_digest,
        )


def pin_for_tool(repository, alias):
    row = repository.run(Statement.MCP_ACTIVE_PIN, (alias,)).fetchone()
    if row is None:
        return None
    try:
        descriptor, validator = verified_descriptor(row["descriptor"], row["descriptor_digest"])
        if mcp_route(alias) != (row["server_id"], descriptor.name):
            raise ValueError
    except (ValueError, TypeError, RecursionError):
        raise SocError("INVALID_MCP_PIN", 409) from None
    return MCPPin(alias, row["server_id"], row["server_name"], row["server_version"], row["endpoint_digest"],
                  row["active_version"], row["generation"], row["status"], row["descriptor_digest"],
                  descriptor, validator)


def configured_endpoint(settings, pin):
    endpoint = settings.mcp_endpoints.get(pin.server_id)
    if endpoint is not None and hmac.compare_digest(settings.mcp_endpoint_digests[pin.server_id], pin.endpoint_digest):
        return endpoint
    return None


def invalidate_unclaimed(repository, alias, version):
    cutoff = now()
    repository.run(Statement.MCP_REFUND_RESERVATIONS, (alias, version))
    repository.run(Statement.MCP_EXPIRE_APPROVALS, (alias, version, cutoff))
    return repository.run(Statement.MCP_DENY_UNCLAIMED, (alias, version, cutoff)).rowcount


def quarantine_tool(core, repository, pin, observation, session):
    if not observation.quarantine or not observation.matches(pin) or pin.status != "active":
        return
    affected = invalidate_unclaimed(repository, pin.alias, pin.version)
    event_id = core.events.append(repository, event_type="mcp.tool_quarantined", source="mcp_registry",
        actor_type="service", agent_id=session["agent_id"], session_id=session["session_id"], task_id=session["task_id"],
        policy_version=session["policy_version"], reason_code=observation.reason,
        details={"tool": pin.alias, **pin.stamp(), "observed_digest": observation.observed_digest,
                 "signals": list(observation.signals), "invalidated_decisions": affected})
    changed = repository.run(Statement.MCP_QUARANTINE, (pin.alias, pin.version, pin.generation, event_id)).rowcount
    if changed != 1:
        raise SocError("MCP_PIN_CHANGED", 409)
