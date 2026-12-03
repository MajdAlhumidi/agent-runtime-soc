"""Mock-only tests of the read-only catalogue adapter's trust boundary."""

import gzip
import json
import secrets
from dataclasses import dataclass, field

import httpx
import pytest

from app.actions import STORE_CATALOG_LOOKUP, normalize_action, tool_definition
from app.gateways import catalogue
from app.schemas import ActionRequest


URL = "https://catalogue.example.invalid/items"
SKU = "SKU-100"
ITEM = {"sku": SKU, "title": "Public store item", "price_cents": 1_299}


class LeaseUnavailable(RuntimeError):
    pass


@dataclass(frozen=True)
class FakeLease:
    secret: str = field(repr=False)
    audience: str = URL
    expired: bool = False

    def require(self, *, scope, audience):
        if scope != "catalogue.read" or audience != self.audience:
            raise LeaseUnavailable("CREDENTIAL_UNAVAILABLE")

    def authorization_headers(self):
        if self.expired:
            raise LeaseUnavailable("CREDENTIAL_UNAVAILABLE")
        return {"Authorization": f"Bearer {self.secret}"}


@pytest.fixture
def lease():
    return FakeLease(secret=secrets.token_urlsafe(32))


def mock_http(monkeypatch, handler):
    client = httpx.Client
    calls = []

    def captured(request):
        calls.append(request)
        return handler(request)

    def factory(**kwargs):
        assert kwargs["trust_env"] is False
        assert kwargs["follow_redirects"] is False
        return client(transport=httpx.MockTransport(captured), **kwargs)

    monkeypatch.setattr(catalogue.httpx, "Client", factory)
    return calls


def test_action_schema_and_scoped_get_omit_private_fields(monkeypatch, lease):
    spec = tool_definition(STORE_CATALOG_LOOKUP, mcp=True)["schema"]
    assert spec["required"] == ["sku", "request_id"]
    assert spec["additionalProperties"] is False
    normalized = normalize_action(ActionRequest(
        session_id="session-1", request_id="request-1", kind="tool", name=STORE_CATALOG_LOOKUP,
        target=SKU, arguments={"sku": SKU},
    ))
    assert normalized.arguments == {"sku": SKU}
    calls = mock_http(monkeypatch, lambda _: httpx.Response(200, json={**ITEM, "internal_note": "ignored"}))

    result = catalogue.lookup(URL, SKU, lease, timeout=1)
    assert result == ITEM
    request, = calls
    assert request.method == "GET" and request.url.path == "/items"
    assert dict(request.url.params) == {"sku": SKU}
    assert request.headers["Authorization"] == f"Bearer {lease.secret}"
    assert request.headers["Accept-Encoding"] == "identity"
    assert request.content == b""


@pytest.mark.parametrize("quoted_unicode", [False, True])
def test_refuses_credential_echo_anywhere_in_upstream_json(monkeypatch, lease, quoted_unicode):
    if quoted_unicode:
        escaped = "".join(f"\\u{ord(c):04x}" for c in lease.secret)
        body = ('{' + json.dumps(ITEM)[1:-1] + ',"extra":[{"' + escaped + '":"internal"}]}').encode()
        assert lease.secret.encode() not in body
    else:
        body = json.dumps({**ITEM, "ignored": [f"prefix {lease.secret} suffix"]}).encode()
    mock_http(monkeypatch, lambda _: httpx.Response(200, content=body))

    with pytest.raises(catalogue.CatalogueError) as exc:
        catalogue.lookup(URL, SKU, lease, timeout=1)
    assert exc.value.code == "CATALOGUE_OUTPUT_BLOCKED"
    assert exc.value.blocked is True
    assert lease.secret not in str(exc.value)


@pytest.mark.parametrize("payload", [
    {**ITEM, "price_cents": True},
    {**ITEM, "price_cents": "1299"},
    {**ITEM, "price_cents": -1},
    {**ITEM, "sku": "SKU-200"},
    {**ITEM, "title": "a" * 161},
    {**ITEM, "title": "line one\nline two"},
])
def test_rejects_invalid_projection(monkeypatch, lease, payload):
    mock_http(monkeypatch, lambda _: httpx.Response(200, json=payload))
    with pytest.raises(catalogue.CatalogueError, match="^CATALOGUE_UPSTREAM_UNAVAILABLE$"):
        catalogue.lookup(URL, SKU, lease, timeout=1)


@pytest.mark.parametrize("status", [301, 307, 500, 401])
def test_never_dispatches_redirect_or_releases_provider_error(monkeypatch, lease, status):
    calls = mock_http(monkeypatch, lambda _: httpx.Response(
        status, headers={"Location": "https://other.example.invalid/next"}, text=lease.secret,
    ))
    with pytest.raises(catalogue.CatalogueError, match="^CATALOGUE_UPSTREAM_UNAVAILABLE$") as exc:
        catalogue.lookup(URL, SKU, lease, timeout=1)
    assert len(calls) == 1
    assert lease.secret not in str(exc.value)


def test_expired_or_wrong_audience_lease_never_dispatches(monkeypatch, lease):
    calls = mock_http(monkeypatch, lambda _: httpx.Response(200, json=ITEM))
    with pytest.raises(LeaseUnavailable, match="^CREDENTIAL_UNAVAILABLE$"):
        catalogue.lookup(URL, SKU, FakeLease(lease.secret, expired=True), timeout=1)
    with pytest.raises(LeaseUnavailable, match="^CREDENTIAL_UNAVAILABLE$"):
        catalogue.lookup(URL, SKU, FakeLease(lease.secret, audience="https://other.example.invalid/items"), timeout=1)
    assert not calls


def test_missing_item_has_no_upstream_body(monkeypatch, lease):
    mock_http(monkeypatch, lambda _: httpx.Response(404, text=lease.secret))
    assert catalogue.lookup(URL, SKU, lease, timeout=1) is None


def test_excessive_or_unexpected_encoded_resp_is_withheld(monkeypatch, lease):
    oversized = {**ITEM, "extra": "x" * 33_000}
    compressed = gzip.compress(json.dumps(ITEM).encode())
    responses = iter((
        httpx.Response(200, json=oversized),
        httpx.Response(200, content=compressed, headers={"Content-Encoding": "gzip"}),
    ))
    mock_http(monkeypatch, lambda _: next(responses))
    for _ in range(2):
        with pytest.raises(catalogue.CatalogueError, match="^CATALOGUE_UPSTREAM_UNAVAILABLE$"):
            catalogue.lookup(URL, SKU, lease, timeout=1)


def test_timeout_has_safe_unknown_outcome(monkeypatch, lease):
    def timed_out(_):
        raise httpx.ReadTimeout(f"mock timeout with upstream diagnostic {lease.secret}")

    mock_http(monkeypatch, timed_out)
    with pytest.raises(catalogue.CatalogueError, match="^CATALOGUE_UPSTREAM_TIMEOUT$") as exc:
        catalogue.lookup(URL, SKU, lease, timeout=1)
    assert exc.value.status == "UNKNOWN"
    assert lease.secret not in str(exc.value)
