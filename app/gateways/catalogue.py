"""Read-only connector for one operator-configured store catalogue endpoint."""

from __future__ import annotations

import json
import time
from typing import Annotated, Literal, TYPE_CHECKING

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ..ops_log import private_transport
from ..schemas import CatalogueArgs, Identifier, NonNegative

if TYPE_CHECKING:
    from ..credential_broker import CredentialLease


_MAX_RESPONSE_BYTES = 32_768


class CatalogueError(RuntimeError):
    """Public error code and outcome with no upstream diagnostic data."""

    def __init__(
        self, code: str = "CATALOGUE_UPSTREAM_UNAVAILABLE", *,
        status: Literal["FAILED", "UNKNOWN"] = "FAILED",
    ):
        super().__init__(code)
        self.code = code
        self.status = status
        self.blocked = code == "CATALOGUE_OUTPUT_BLOCKED"


class _CatalogueItem(BaseModel):
    model_config = ConfigDict(strict=True, extra="ignore")

    sku: Identifier
    title: Annotated[str, Field(min_length=1, max_length=160)]
    price_cents: NonNegative


def _contains_secret(payload, secret: str) -> bool:
    pending = [payload]
    while pending:
        item = pending.pop()
        if isinstance(item, str) and secret in item:
            return True
        if isinstance(item, dict):
            pending.extend(item.keys())
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
    return False


def lookup(url: str, sku: str, credential: CredentialLease, *, timeout: float) -> dict | None:
    """Use a short-lived lease for one read of the authorized SKU."""
    boundary = {"target": sku} if getattr(credential, "delegation", None) is not None else {}
    credential.require(scope="catalogue.read", audience=url, **boundary)
    try:
        sku = CatalogueArgs(sku=sku).sku
    except ValidationError:
        raise CatalogueError("CATALOGUE_INPUT_BLOCKED") from None
    if credential.secret in sku:
        raise CatalogueError("CATALOGUE_INPUT_BLOCKED")

    body = bytearray()
    deadline = time.monotonic() + timeout
    try:
        with private_transport(), httpx.Client(timeout=timeout, trust_env=False, follow_redirects=False) as client:
            with client.stream(
                "GET", url, params={"sku": sku},
                headers={**credential.authorization_headers(), "Accept": "application/json", "Accept-Encoding": "identity"},
            ) as response:
                if time.monotonic() >= deadline:
                    raise CatalogueError("CATALOGUE_UPSTREAM_TIMEOUT", status="UNKNOWN")
                if response.status_code == 404:
                    return None
                if response.status_code != 200 or response.headers.get("Content-Encoding", "identity").lower() != "identity":
                    raise CatalogueError()
                for chunk in response.iter_bytes():
                    if time.monotonic() >= deadline:
                        raise CatalogueError("CATALOGUE_UPSTREAM_TIMEOUT", status="UNKNOWN")
                    if len(body) + len(chunk) > _MAX_RESPONSE_BYTES:
                        raise CatalogueError()
                    body.extend(chunk)
    except httpx.TimeoutException:
        raise CatalogueError("CATALOGUE_UPSTREAM_TIMEOUT", status="UNKNOWN") from None
    except httpx.HTTPError:
        raise CatalogueError() from None

    if credential.secret.encode("utf-8") in body:
        raise CatalogueError("CATALOGUE_OUTPUT_BLOCKED")
    try:
        payload = json.loads(body)
        if _contains_secret(payload, credential.secret):
            raise CatalogueError("CATALOGUE_OUTPUT_BLOCKED")
        item = _CatalogueItem.model_validate(payload)
    except (ValueError, RecursionError):
        raise CatalogueError() from None
    if item.sku != sku or not item.title.isprintable() or not item.title.strip():
        raise CatalogueError()
    return item.model_dump()
