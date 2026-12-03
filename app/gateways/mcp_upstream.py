"""Fixed-destination MCP JSON Streamable HTTP transport with bounded frames."""
import hmac
import json
import math
from time import monotonic

import httpx

from ..actions import bound_json
from ..mcp_registry import (MAX_FRAME_DEPTH, MAX_INVENTORY_BYTES, MAX_OUTPUT_BYTES, MAX_TOOLS,
                            MCPDescriptor, MCPObservation, configured_endpoint, injection_signals)
from ..ops_log import private_transport
from ..security import fingerprint


PROTOCOL_VERSION = "2025-11-25"
_INIT_BYTES = 8192


class MCPFailure(RuntimeError):
    def __init__(self, code, *, quarantine=False):
        super().__init__(code)
        self.code = code
        self.quarantine = quarantine


def _unique_object(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("Duplicate JSON keys")
    return result


def _finite_float(token):
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("Nonfinite JSON number")
    return value


def _decode_frame(buffer):
    text = buffer.decode("utf-8")
    depth = 0
    quoted = escaped = False
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "{[":
            depth += 1
            if depth > MAX_FRAME_DEPTH:
                raise ValueError("MCP frame depth exceeded")
        elif char in "}]":
            depth -= 1
    payload = json.loads(text, object_pairs_hook=_unique_object, parse_float=_finite_float, parse_constant=_finite_float)
    bound_json(payload, max_depth=MAX_FRAME_DEPTH, max_nodes=8192)
    return payload


class MCPConnection:
    """Metadata and execution for one probed, stateless upstream endpoint."""
    def __init__(self, client, endpoint, timeout):
        self._client = client
        self._endpoint = endpoint
        self._timeout = timeout
        self._items = {}
        self._identity = None
        self._verified = None

    def _post(self, method, params, *, request_id, limit, deadline):
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise MCPFailure("MCP_UPSTREAM_UNAVAILABLE")
        headers = {"Accept": "application/json, text/event-stream", "Accept-Encoding": "identity"}
        if method != "initialize":
            headers["MCP-Protocol-Version"] = PROTOCOL_VERSION
        body = {"jsonrpc": "2.0", "method": method}
        if request_id is not None:
            body["id"] = request_id
        if params is not None:
            body["params"] = params
        request = httpx.Request("POST", self._endpoint, headers=headers, json=body,
                                extensions={"timeout": httpx.Timeout(remaining).as_dict()})
        try:
            with private_transport():
                response = self._client.send(request, stream=True, follow_redirects=False)
                try:
                    if response.headers.get("Mcp-Session-Id") is not None:
                        raise MCPFailure("MCP_STATEFUL_TRANSPORT_UNSUPPORTED")
                    if request_id is None and response.status_code == 202:
                        return None
                    if response.status_code != 200:
                        raise MCPFailure("MCP_UPSTREAM_UNAVAILABLE")
                    if (response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json"
                            or response.headers.get("Content-Encoding", "identity").lower() != "identity"):
                        raise MCPFailure("MCP_UNSUPPORTED_CONTENT_TYPE")
                    buffer = bytearray()
                    for chunk in response.iter_bytes(chunk_size=4096):
                        if monotonic() >= deadline:
                            raise MCPFailure("MCP_UPSTREAM_UNAVAILABLE")
                        if len(buffer) + len(chunk) > limit:
                            raise MCPFailure("MCP_RESPONSE_TOO_LARGE")
                        buffer.extend(chunk)
                finally:
                    response.close()
        except httpx.HTTPError:
            raise MCPFailure("MCP_UPSTREAM_UNAVAILABLE") from None
        try:
            message = _decode_frame(buffer)
            if (not isinstance(message, dict) or message.get("jsonrpc") != "2.0"
                    or type(message.get("id")) is not int or message["id"] != request_id
                    or "error" in message or not isinstance(message.get("result"), dict)):
                raise ValueError
        except (ValueError, TypeError, RecursionError):
            raise MCPFailure("MCP_INVALID_RESPONSE") from None
        return message["result"]

    def read_inventory(self, pin, *, deadline=None):
        if deadline is None:
            deadline = monotonic() + self._timeout
        result = self._post("initialize", {
            "protocolVersion": PROTOCOL_VERSION, "capabilities": {},
            "clientInfo": {"name": "agent-runtime-soc", "version": "0.2.0"},
        }, request_id=1, limit=_INIT_BYTES, deadline=deadline)
        info = result.get("serverInfo")
        if (not isinstance(info, dict) or info.get("name") != pin.server_name
                or info.get("version") != pin.server_version):
            raise MCPFailure("MCP_SERVER_IDENTITY_MISMATCH", quarantine=True)
        if result.get("protocolVersion") != PROTOCOL_VERSION:
            raise MCPFailure("MCP_PROTOCOL_VERSION_UNSUPPORTED")
        capabilities = result.get("capabilities")
        if not isinstance(capabilities, dict) or not isinstance(capabilities.get("tools"), dict):
            raise MCPFailure("MCP_TOOLS_UNAVAILABLE")
        self._post("notifications/initialized", None, request_id=None, limit=0, deadline=deadline)
        try:
            inventory = self._post("tools/list", {}, request_id=2, limit=MAX_INVENTORY_BYTES, deadline=deadline)
        except MCPFailure as exc:
            if exc.code in {"MCP_RESPONSE_TOO_LARGE", "MCP_INVALID_RESPONSE"}:
                raise MCPFailure("MCP_INVENTORY_UNVERIFIED", quarantine=True) from None
            raise
        entries = inventory.get("tools")
        if (not isinstance(entries, list) or len(entries) > MAX_TOOLS or inventory.get("nextCursor") is not None):
            raise MCPFailure("MCP_INVENTORY_UNVERIFIED", quarantine=True)
        for item in entries:
            name = item.get("name") if isinstance(item, dict) else None
            if not isinstance(name, str) or name in self._items:
                raise MCPFailure("MCP_INVENTORY_UNVERIFIED", quarantine=True)
            self._items[name] = item
        self._identity = (pin.server_id, pin.server_name, pin.server_version, pin.endpoint_digest)

    def verify(self, pin):
        if self._identity != (pin.server_id, pin.server_name, pin.server_version, pin.endpoint_digest):
            return MCPObservation(pin, "MCP_SERVER_IDENTITY_MISMATCH")
        item = self._items.get(pin.descriptor.name)
        if item is None:
            return MCPObservation(pin, "MCP_DESCRIPTOR_MISSING", quarantine=True)
        try:
            descriptor = MCPDescriptor.model_validate({
                "name": item.get("name"), "description": item.get("description"), "input_schema": item.get("inputSchema"),
            })
            digest = fingerprint(descriptor.model_dump(mode="json"))
        except (ValueError, TypeError, RecursionError):
            return MCPObservation(pin, "MCP_DESCRIPTOR_INVALID", quarantine=True)
        if not hmac.compare_digest(digest, pin.digest):
            return MCPObservation(pin, "MCP_DESCRIPTOR_DRIFT", digest, True,
                                  tuple(injection_signals(descriptor.description)))
        self._verified = pin
        return MCPObservation(pin, observed_digest=digest)

    def invoke(self, arguments):
        if self._verified is None:
            raise MCPFailure("MCP_LIVE_VERIFICATION_REQUIRED")
        name = self._verified.descriptor.name
        # A context never issues tools/call twice, even if its result is lost.
        self._verified = None
        result = self._post("tools/call", {"name": name, "arguments": arguments}, request_id=3,
                            limit=MAX_OUTPUT_BYTES, deadline=monotonic() + self._timeout)
        content = result.get("content", [])
        structured = result.get("structuredContent")
        is_error = result.get("isError", False)
        if (type(is_error) is not bool or not isinstance(content, list)
                or ("content" not in result and "structuredContent" not in result)
                or any(not isinstance(item, dict) or item.get("type") != "text"
                       or not isinstance(item.get("text"), str) for item in content)
                or ("structuredContent" in result and not isinstance(structured, dict))):
            raise MCPFailure("MCP_INVALID_OUTPUT")
        safe_shape = {"content": [{"type": "text", "text": item["text"]} for item in content]}
        if structured is not None:
            safe_shape["structuredContent"] = structured
        return safe_shape, is_error


class MCPUpstream:
    def __init__(self, settings, *, transport=None):
        self._settings = settings
        self._client = (httpx.Client(transport=transport, verify=True, trust_env=False, follow_redirects=False)
                        if settings.mcp_endpoints else None)

    def close(self):
        if self._client is not None:
            self._client.close()

    def discover(self, pin, *, deadline=None):
        endpoint = configured_endpoint(self._settings, pin)
        if pin.status != "active" or endpoint is None or self._client is None:
            raise MCPFailure("MCP_SERVER_NOT_ALLOWED")
        connection = MCPConnection(self._client, endpoint, min(self._settings.request_timeout, 5.0))
        connection.read_inventory(pin, deadline=deadline)
        return connection
