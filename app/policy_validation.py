"""Bounded validators over the same normalized arguments used for dispatch."""
from ipaddress import ip_address
import re
from typing import Annotated, Literal
from urllib.parse import urlsplit

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from pydantic import BaseModel, ConfigDict, Field, JsonValue, PrivateAttr, model_validator
from pydantic_core import SchemaError as RegexError, SchemaValidator, core_schema

from .security import canonical_json, now
from .storage.statements import Statement


MAX_POLICY_BYTES = 65_536
MAX_VALUE_LENGTH = 2048
FieldName = Annotated[str, Field(pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,79}$")]
Host = Annotated[str, Field(min_length=1, max_length=253)]
Pattern = Annotated[str, Field(min_length=1, max_length=160)]
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_LEGACY_IP_PART = re.compile(r"(?:[0-9]+|0x[0-9a-f]+)")
_BAD_ESCAPE = re.compile(r"%(?![0-9a-fA-F]{2})")
_SCHEMA_KEYS = frozenset({
    "$schema", "type", "properties", "required", "additionalProperties", "items",
    "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "enum", "const",
    "minLength", "maxLength", "minItems", "maxItems", "minProperties", "maxProperties",
})
_SCHEMA_URI = "https://json-schema.org/draft/2020-12/schema"


class BoundedConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, allow_inf_nan=False)


def _hostname(value: str) -> tuple[str, bool]:
    # Keep IDNs explicit: write their ASCII A-labels in both policy and URLs.
    host = value.lower().removesuffix(".")
    if not value.isascii() or not host or "%" in host or len(host) > 253:
        raise ValueError("Invalid hostname")
    try:
        address = ip_address(host)
    except ValueError:
        labels = host.split(".")
        if (not all(_DNS_LABEL.fullmatch(label) for label in labels)
                or _LEGACY_IP_PART.fullmatch(labels[-1])):
            raise ValueError("Invalid hostname") from None
        return host, False
    if host != value.lower():
        raise ValueError("Invalid IP literal")
    return str(address), True


class URLPolicy(BoundedConfig):
    hosts: list[Host] = Field(min_length=1, max_length=16)
    schemes: list[Literal["http", "https"]] = Field(default_factory=lambda: ["https"], min_length=1, max_length=2)
    include_subdomains: bool = False
    allow_ip_literals: bool = False
    ports: list[Annotated[int, Field(ge=1, le=65535)]] | None = Field(default=None, min_length=1, max_length=8)
    _hosts: frozenset[str] = PrivateAttr()

    @model_validator(mode="after")
    def validate_hosts(self):
        allowed = set()
        for entry in self.hosts:
            hostname, literal = _hostname(entry)
            if literal and not self.allow_ip_literals:
                raise ValueError("IP literals require explicit permission")
            if hostname in allowed:
                raise ValueError("Duplicate destination hostname")
            allowed.add(hostname)
        self._hosts = frozenset(allowed)
        return self

    def permits(self, value: object) -> bool:
        if (not isinstance(value, str) or len(value) > MAX_VALUE_LENGTH or not value.isascii()
                or any(ord(char) <= 32 or ord(char) == 127 for char in value)
                or any(char in value for char in '\\<>"{}|^' + chr(96)) or _BAD_ESCAPE.search(value)):
            return False
        try:
            url = urlsplit(value)
            if url.scheme not in self.schemes or not url.hostname or "@" in url.netloc or "#" in value:
                return False
            # urlsplit accepts malformed bracket syntax and silently normalizes
            # some input. Parse the whole authority and require an exact shape.
            authority = re.fullmatch(r"(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(?::([0-9]{1,5}))?", url.netloc)
            if authority is None:
                return False
            token, port_text = authority.groups()
            hostname, literal = _hostname(token.strip("[]"))
            if token.startswith("[") != (literal and ":" in hostname):
                return False
            default_port = 443 if url.scheme == "https" else 80
            port = url.port if port_text is not None else default_port
        except ValueError:
            return False
        if port not in (self.ports or [default_port]):
            return False
        if literal:
            return self.allow_ip_literals and hostname in self._hosts
        return hostname in self._hosts or (
            self.include_subdomains and any(hostname.endswith("." + host) for host in self._hosts)
        )


class RegexPolicy(BoundedConfig):
    allow: list[Pattern] = Field(default_factory=list, max_length=4)
    deny: list[Pattern] = Field(default_factory=list, max_length=4)
    _allow: tuple[SchemaValidator, ...] = PrivateAttr()
    _deny: tuple[SchemaValidator, ...] = PrivateAttr()

    @model_validator(mode="after")
    def compile_patterns(self):
        if not (self.allow or self.deny):
            raise ValueError("Specify at least one regex")
        try:
            self._allow = tuple(SchemaValidator(core_schema.str_schema(
                pattern=pattern, strict=True, regex_engine="rust-regex")) for pattern in self.allow)
            self._deny = tuple(SchemaValidator(core_schema.str_schema(
                pattern=pattern, strict=True, regex_engine="rust-regex")) for pattern in self.deny)
        except RegexError:
            raise ValueError("Invalid or unsupported bounded regex") from None
        return self

    def permits(self, value: object) -> bool:
        return (isinstance(value, str) and len(value) <= MAX_VALUE_LENGTH
                and (not self._allow or any(pattern.isinstance_python(value) for pattern in self._allow))
                and not any(pattern.isinstance_python(value) for pattern in self._deny))


def compile_argument_schema(schema: dict[str, JsonValue], *, annotations=False) -> Draft202012Validator:
    keywords = _SCHEMA_KEYS | {"title", "description", "default", "examples"} if annotations else _SCHEMA_KEYS
    if schema.get("type") != "object" or len(canonical_json(schema).encode("utf-8")) > 8192:
        raise ValueError("Expected a bounded JSON Schema for an object")
    nodes = [(schema, 0)]
    checked = 0
    while nodes:
        node, depth = nodes.pop()
        checked += 1
        if (depth > 4 or checked > 48 or not isinstance(node, dict) or node.keys() - keywords
                or ("$schema" in node and (depth != 0 or node["$schema"] != _SCHEMA_URI))):
            raise ValueError("Unsupported JSON Schema keyword or shape")
        properties = node.get("properties", {})
        if not isinstance(properties, dict) or len(properties) > 16:
            raise ValueError("Too many JSON Schema properties")
        nodes.extend((value, depth + 1) for value in properties.values())
        if "items" in node:
            nodes.append((node["items"], depth + 1))
        if "additionalProperties" in node and type(node["additionalProperties"]) is not bool:
            raise ValueError("Use a boolean additionalProperties")
        if isinstance(node.get("enum"), list) and len(node["enum"]) > 32:
            raise ValueError("Too many JSON Schema enum values")
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError:
        raise ValueError("Invalid bounded JSON Schema") from None
    return Draft202012Validator(schema)


class RateLimit(BoundedConfig):
    max_calls: int = Field(ge=1, le=10_000)
    window_seconds: int = Field(ge=1, le=86_400)


class ParameterPolicy(BoundedConfig):
    argument_schema: dict[str, JsonValue] | None = Field(default=None, exclude_if=lambda value: value is None)
    urls: dict[FieldName, URLPolicy] = Field(default_factory=dict, max_length=8, exclude_if=lambda value: not value)
    regex: dict[FieldName, RegexPolicy] = Field(default_factory=dict, max_length=8, exclude_if=lambda value: not value)
    destination: URLPolicy | None = Field(default=None, exclude_if=lambda value: value is None)
    rate_limit: RateLimit | None = Field(default=None, exclude_if=lambda value: value is None)
    _schema: Draft202012Validator | None = PrivateAttr(default=None)

    @model_validator(mode="after")
    def compile_schema(self):
        if self.argument_schema is not None:
            self._schema = compile_argument_schema(self.argument_schema)
        if not (self._schema or self.urls or self.regex or self.destination or self.rate_limit):
            raise ValueError("Specify at least one parameter constraint")
        return self

    def denial(self, arguments, destination):
        if self._schema is not None and not self._schema.is_valid(arguments):
            return "PARAMETER_SCHEMA_DENIED"
        if ((self.destination is not None and not self.destination.permits(destination))
                or any(not rule.permits(arguments.get(name)) for name, rule in self.urls.items())):
            return "PARAMETER_URL_DENIED"
        if any(not rule.permits(arguments.get(name)) for name, rule in self.regex.items()):
            return "PARAMETER_REGEX_DENIED"
        return None


def rate_scope(session) -> str:
    conversation = session["conversation_digest"]
    return "c:" + conversation if conversation is not None else "s:" + session["session_id"]


class ToolRateWindow:
    """A fixed UTC bucket observed under the caller's claim transaction."""
    def __init__(self, repository, session, tool, *, captured=None):
        self.repository = repository
        self.agent_id = session["agent_id"]
        self.scope = rate_scope(session)
        self.version = session["policy_version"]
        self.tool = tool
        self.captured = now() if captured is None else captured

    def _bucket(self, limit):
        return int(self.captured) // limit.window_seconds * limit.window_seconds

    def historical_count(self, limit, *, excluding="", before_seq=None):
        # Bounded even when a newly introduced or tighter policy sees old traffic.
        statement = Statement.TOOL_RATE_CLAIM_COUNT if before_seq is None else Statement.TOOL_RATE_AUDIT_COUNT
        params = (self.agent_id, self.scope, self.tool, self._bucket(limit), self._bucket(limit) + limit.window_seconds,
                  excluding, limit.max_calls)
        return self.repository.run(statement, params if before_seq is None else (*params, before_seq)).fetchone()[0]

    def count(self, limit):
        start = self._bucket(limit)
        cached = self.repository.run(Statement.TOOL_RATE_COUNTER, (self.agent_id, self.scope, self.tool)).fetchone()
        if (cached is not None and cached["policy_version"] == self.version
                and cached["window_start"] == start and cached["window_seconds"] == limit.window_seconds):
            return cached["claims"]
        return self.historical_count(limit)

    def consume(self, limit, prior_count):
        self.repository.run(Statement.SET_TOOL_RATE_COUNTER, (
            self.agent_id, self.scope, self.tool, self.version, limit.window_seconds, self._bucket(limit), prior_count + 1,
        ))
