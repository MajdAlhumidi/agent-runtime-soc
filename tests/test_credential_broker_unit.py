import json
import traceback

import pytest

from app import credential_broker
from app.credential_broker import (
    BrokerUnavailable, CredentialBroker, CredentialReference, LeasedSecret, VaultProvider, parse_reference,
)
from app.security import fingerprint


SCOPE = "catalogue.read"
AUDIENCE = "https://catalogue.example.invalid/v1/item"
LOCATOR = "SOC_FIXTURE_CATALOGUE_LEASE"
CANARY = "synthetic_broker_canary_catalogue_1"


@pytest.fixture
def clock(monkeypatch):
    times = {"unix": 1000.0, "monotonic": 100.0}
    monkeypatch.setattr(credential_broker, "now", lambda: times["unix"])
    monkeypatch.setattr(credential_broker, "monotonic", lambda: times["monotonic"])
    return times


def envelope(**overrides):
    return json.dumps({"token": CANARY, "scope": SCOPE, "audience": AUDIENCE,
                       "expires_at": 1120.0, **overrides})


@pytest.mark.parametrize("source", ["env", "file"])
def test_broker_readers_issue_scoped_renewable_local_leases(source, monkeypatch, tmp_path, clock):
    if source == "env":
        monkeypatch.setenv(LOCATOR, envelope())
        spec = f"env:{LOCATOR}"
        locator = LOCATOR
    else:
        location = tmp_path / "catalogue lease.json"
        location.write_text(envelope(), encoding="utf-8")
        spec = f"file:{location}"
        locator = str(location)
    reference = parse_reference(spec, scope=SCOPE, audience=AUDIENCE)
    assert reference.scope == SCOPE
    assert reference.audience_digest == fingerprint(AUDIENCE)
    assert locator not in repr(reference)

    broker = CredentialBroker()
    lease = broker.resolve(reference, scope=SCOPE, audience=AUDIENCE)
    lease.require(scope=SCOPE, audience=AUDIENCE)
    assert lease.authorization_headers() == {"Authorization": f"Bearer {CANARY}"}
    assert lease.expires_at == 1060.0
    assert CANARY not in repr(lease)
    with pytest.raises(BrokerUnavailable, match="^CREDENTIAL_UNAVAILABLE$"):
        lease.require(scope=SCOPE, audience="https://unapproved.example.invalid")
    clock["unix"] = 900.0
    clock["monotonic"] = 160.0
    with pytest.raises(BrokerUnavailable, match="^CREDENTIAL_UNAVAILABLE$"):
        lease.authorization_headers()


@pytest.mark.parametrize("overrides", [
    {"scope": "llm.inference"},
    {"audience": "https://other.example.invalid/v1/item"},
    {"expires_at": 1000.0},
    {"expires_at": float("inf")},
    {"expires_at": False},
    {"expires_at": "1120"},
    {"token": "synthetic\r\nfixture"},
    {"token": ""},
    {"token": "x" * 5000},
    {"extra_field": "unexpected"},
])
def test_malformed_expired_or_unscoped_envelope_fails_closed(overrides, monkeypatch, clock):
    monkeypatch.setenv(LOCATOR, envelope(**overrides))
    reference = parse_reference(f"env:{LOCATOR}", scope=SCOPE, audience=AUDIENCE)
    with pytest.raises(BrokerUnavailable, match="^CREDENTIAL_UNAVAILABLE$") as raised:
        CredentialBroker().resolve(reference, scope=SCOPE, audience=AUDIENCE)
    assert raised.value.__context__ is None
    assert CANARY not in str(raised.value)


@pytest.mark.parametrize("raw", ["[", '{"token":"duplicate","token":"other"}', "Z" * 8193])
def test_invalid_or_oversized_document_is_unavailable(raw, monkeypatch, clock):
    monkeypatch.setenv(LOCATOR, raw)
    reference = parse_reference(f"env:{LOCATOR}", scope=SCOPE, audience=AUDIENCE)
    with pytest.raises(BrokerUnavailable, match="^CREDENTIAL_UNAVAILABLE$"):
        CredentialBroker().resolve(reference, scope=SCOPE, audience=AUDIENCE)


def test_file_provider_requires_bounded_regular_file(tmp_path, clock):
    location = tmp_path / "lease.json"
    reference = parse_reference(f"file:{location}", scope=SCOPE, audience=AUDIENCE)
    broker = CredentialBroker()
    with pytest.raises(BrokerUnavailable, match="^CREDENTIAL_UNAVAILABLE$"):
        broker.resolve(reference, scope=SCOPE, audience=AUDIENCE)
    location.mkdir()
    with pytest.raises(BrokerUnavailable, match="^CREDENTIAL_UNAVAILABLE$"):
        broker.resolve(reference, scope=SCOPE, audience=AUDIENCE)
    location.rmdir()
    location.write_bytes(b"x" * 8193)
    with pytest.raises(BrokerUnavailable, match="^CREDENTIAL_UNAVAILABLE$"):
        broker.resolve(reference, scope=SCOPE, audience=AUDIENCE)


@pytest.mark.parametrize("spec", ["env:", "env:not-a-name", "file:relative/lease.json",
                                  "vault:/absolute", "vault:role/../bypass", "legacy_llm:key"])
def test_reference_parser_rejects_unusable_locator(spec):
    with pytest.raises(ValueError, match="^INVALID_CREDENTIAL_REFERENCE$"):
        parse_reference(spec, scope=SCOPE, audience=AUDIENCE)


def test_vault_fetch_uses_exact_binding_and_expiry(clock):
    requests = []

    def fetch(locator, *, scope, audience):
        requests.append((locator, scope, audience))
        return LeasedSecret(CANARY, scope, audience, 1010.0)

    reference = parse_reference("vault:service/catalogue-read", scope=SCOPE, audience=AUDIENCE)
    with pytest.raises(BrokerUnavailable):
        CredentialBroker().resolve(reference, scope=SCOPE, audience=AUDIENCE)
    broker = CredentialBroker({"vault": VaultProvider(fetch)})
    with pytest.raises(BrokerUnavailable):
        broker.resolve(reference, scope=SCOPE, audience=AUDIENCE + "/other")
    with pytest.raises(BrokerUnavailable):
        broker.resolve(reference, scope="llm.analyst", audience=AUDIENCE)
    assert requests == []
    lease = broker.resolve(reference, scope=SCOPE, audience=AUDIENCE)
    assert requests == [("service/catalogue-read", SCOPE, AUDIENCE)]
    assert lease.expires_at == 1010.0
    clock["unix"] = 1010.0
    with pytest.raises(BrokerUnavailable):
        lease.authorization_headers()


def test_secret_provider_errors_drop_private_diagnostics(clock):
    def fetch(locator, *, scope, audience):
        raise RuntimeError(f"Mock provider diagnostic: {CANARY}")

    reference = parse_reference("vault:service/catalogue-read", scope=SCOPE, audience=AUDIENCE)
    with pytest.raises(BrokerUnavailable, match="^CREDENTIAL_UNAVAILABLE$") as raised:
        CredentialBroker({"vault": VaultProvider(fetch)}).resolve(reference, scope=SCOPE, audience=AUDIENCE)
    assert raised.value.__context__ is raised.value.__cause__ is None
    assert CANARY not in "".join(traceback.format_exception(raised.value))


def test_legacy_key_is_only_usable_with_explicit_llm_binding(clock):
    broker = CredentialBroker(legacy_key="legacy")
    for scope in ("llm.inference", "llm.analyst"):
        reference = CredentialReference(scope, "legacy_llm", "SOC_LLM_UPSTREAM_KEY", fingerprint(AUDIENCE))
        lease = broker.resolve(reference, scope=scope, audience=AUDIENCE)
        assert lease.authorization_headers() == {"Authorization": "Bearer legacy"}
        assert lease.expires_at == 1060.0
    catalogue = CredentialReference(SCOPE, "legacy_llm", "SOC_LLM_UPSTREAM_KEY", fingerprint(AUDIENCE))
    with pytest.raises(BrokerUnavailable, match="^CREDENTIAL_UNAVAILABLE$"):
        broker.resolve(catalogue, scope=SCOPE, audience=AUDIENCE)
    with pytest.raises(BrokerUnavailable, match="^CREDENTIAL_UNAVAILABLE$"):
        broker.resolve(None, scope="llm.inference", audience=AUDIENCE)


def test_nonfinite_clock_fails_closed(monkeypatch, clock):
    monkeypatch.setenv(LOCATOR, envelope())
    reference = parse_reference(f"env:{LOCATOR}", scope=SCOPE, audience=AUDIENCE)
    clock["unix"] = float("nan")
    with pytest.raises(BrokerUnavailable, match="^CREDENTIAL_UNAVAILABLE$"):
        CredentialBroker().resolve(reference, scope=SCOPE, audience=AUDIENCE)
