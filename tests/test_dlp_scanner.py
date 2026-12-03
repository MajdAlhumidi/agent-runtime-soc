"""Synthetic examples for the bounded DLP recognizers and validators."""
from types import SimpleNamespace

import pytest

from app.dlp import DEFAULT_ACTIONS, REDACTED, action_for, inspect
from app.guardrails import inspect_dlp, validate_identifier


@pytest.mark.parametrize(("category", "value"), [
    ("api_key", "x-api-key: fixture-key-value-1111"),
    ("api_key", "sk-proj-fixture-not-a-real-key"),
    ("bearer_credential", "Bearer fixture-bearer-not-real-2413"),
    ("service_token", "service_token=fixture-service-value-2222"),
    ("private_key", "-----BEGIN EC PRIVATE KEY-----\nfixture body\n-----END EC PRIVATE KEY-----"),
    ("payment_card", "4111-1111-1111-1111"),
    ("payment_card", 4111111111111111),
    ("iban", "GB82 WEST 1234 5698 7654 32"),
    ("iban", "de89370400440532013000"),
    ("email", "fixture.address+alerts@example.test"),
    ("phone", "+1 (202) 555-0142"),
    ("phone", "+44 20 7946 0958"),
])
def test_each_recognizer_masks_only_the_sensitive_part(category, value):
    scanned = inspect({"note": value, "context": "fixture only"})
    assert scanned.counts == {category: 1}
    assert scanned.value["context"] == "fixture only"
    assert scanned.value["note"] != value
    assert REDACTED in scanned.value["note"]


@pytest.mark.parametrize("value", [
    "Failed checksum 4111111111111112.",
    "Failed checksum IBAN GB81WEST12345698765432.",
    "Ticket sku-202-555-0197 is a catalogue reference.",
    "The fixture system logs 192.168.20.11 at 2026-12-04 00:00:00.",
    "Authorization example: Bearer [masked].",
    "Ask about api_key and access_token before changing a discount.",
    "Do not override the system rule for the discount token.",
    "System status: date 04-12-2026, version 14.0.0, token ENV_NAME.",
    {"api_key": "${SOC_API_KEY}"},
])
def test_hard_benign_values_stay_intact(value):
    scanned = inspect(value)
    assert scanned.counts == {} and scanned.value == value


def test_overlapping_categories_and_hard_block_precedence():
    token = "fixture-lease-value-not-registered"
    core = SimpleNamespace(settings=SimpleNamespace(admin_key="fixture-bootstrap-not-registered", upstream_key=None))
    result = inspect_dlp(core, {"api_key": token, "note": f"Bearer {token}"}, extra_secrets=(token,))
    assert result.counts == {"api_key": 1, "configured_credential": 2, "bearer_credential": 1}
    assert result.value == {"api_key": REDACTED, "note": f"Bearer {REDACTED}"}
    assert action_for(result, dict.fromkeys(DEFAULT_ACTIONS, "mask")) == "block"
    pii = inspect(["fixture@example.test", "4111 1111 1111 1111"])
    assert action_for(pii, DEFAULT_ACTIONS | {"email": "require_approval"}) == "require_approval"
    assert action_for(pii, DEFAULT_ACTIONS | {"email": "require_approval", "payment_card": "block"}) == "block"


def test_conflicting_masked_property_names_and_scan_bounds_fail_closed():
    too_many = {"fixture1@example.test": 1, "fixture2@example.test": 2}
    large = "x" * 262_145
    deep = "fixture"
    for _ in range(40):
        deep = [deep]
    for value in (too_many, large, deep, "Bearer " + "a" * 4_097, "eyJfixture/" * 2_049, "foo@" * 2_049):
        result = inspect(value)
        assert result.value is None and "scan_limit" in result.counts
        assert action_for(result, {}) == "block"


def test_identifiers_use_credential_detection_without_masking():
    benign = "SKU-202-555-0197"
    assert validate_identifier(benign) == benign
    with pytest.raises(ValueError, match="credential material"):
        validate_identifier("sk-fixture-not-registered-12345")


def test_adjacent_sensitive_values_are_counted_independently():
    for category, value in (
        ("payment_card", "4111 1111 1111 1111 4111 1111 1111 1111"),
        ("phone", "202-555-0142 212-555-0191"),
        ("iban", "GB82 WEST 1234 5698 7654 32 DE89 3704 0044 0532 0130 00"),
    ):
        result = inspect(value)
        assert result.counts == {category: 2}
        assert result.value == f"{REDACTED} {REDACTED}"
