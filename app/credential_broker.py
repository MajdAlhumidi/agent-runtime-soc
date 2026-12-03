"""Resolve operator-configured references into short-lived gateway credentials."""

from collections.abc import Mapping
from dataclasses import dataclass, field
import hmac
import json
import math
import os
from pathlib import Path
import re
import stat
from time import monotonic
from typing import Protocol

from .ops_log import private_transport
from .delegation import DelegatedAuthority
from .security import fingerprint, now


_ALLOWED_SCOPES = frozenset({"llm.inference", "llm.analyst", "catalogue.read"})
_LLM_SCOPES = frozenset({"llm.inference", "llm.analyst"})
_MAX_LEASE_SECONDS = 60
_MAX_ENVELOPE_BYTES = 8192
_MAX_TOKEN_LENGTH = 4096
_ENV_LOCATOR = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
_VAULT_LOCATOR = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_-][A-Za-z0-9_.-]*)*")
_VISIBLE_TOKEN = re.compile(r"[!-~]+")


class BrokerUnavailable(RuntimeError):
    def __init__(self):
        super().__init__("CREDENTIAL_UNAVAILABLE")


@dataclass(frozen=True, slots=True)
class CredentialReference:
    scope: str
    provider: str
    locator: str = field(repr=False)
    audience_digest: str


def _valid_locator(provider, locator):
    if not isinstance(locator, str) or not 1 <= len(locator) <= 2048 or not locator.isprintable():
        return False
    if provider == "env":
        return _ENV_LOCATOR.fullmatch(locator) is not None
    if provider == "file":
        return Path(locator).is_absolute()
    if provider == "vault":
        return _VAULT_LOCATOR.fullmatch(locator) is not None
    return False


def parse_reference(spec: str, *, scope: str, audience: str) -> CredentialReference:
    """Parse a named reference supplied by trusted server configuration."""
    provider, sep, locator = spec.partition(":") if isinstance(spec, str) else ("", "", "")
    if (not sep or not _valid_locator(provider, locator)
            or not isinstance(scope, str) or scope not in _ALLOWED_SCOPES
            or not isinstance(audience, str) or not audience.isprintable()):
        raise ValueError("INVALID_CREDENTIAL_REFERENCE")
    return CredentialReference(scope, provider, locator, fingerprint(audience))


@dataclass(frozen=True, slots=True)
class LeasedSecret:
    """Provider result; expires_at is a UTC Unix timestamp."""

    token: str = field(repr=False)
    scope: str
    audience: str = field(repr=False)
    expires_at: float


class SecretProvider(Protocol):
    def issue(self, locator: str, *, scope: str, audience: str) -> LeasedSecret: ...


class VaultProvider:
    """Adapter boundary for an operator-configured Vault client and its lease mapping."""

    def __init__(self, fetch):
        self._fetch = fetch

    def issue(self, locator: str, *, scope: str, audience: str) -> LeasedSecret:
        return self._fetch(locator, scope=scope, audience=audience)


def _unique_fields(pairs):
    values = dict(pairs)
    if len(values) != len(pairs):
        raise BrokerUnavailable()
    return values


def _decode_lease(raw):
    if len(raw) > _MAX_ENVELOPE_BYTES:
        raise BrokerUnavailable()
    values = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields)
    if not isinstance(values, dict) or set(values) != {"token", "scope", "audience", "expires_at"}:
        raise BrokerUnavailable()
    return LeasedSecret(**values)


class _EnvironmentProvider:
    def issue(self, locator: str, *, scope: str, audience: str) -> LeasedSecret:
        raw = os.getenv(locator)
        if raw is None or len(raw) > _MAX_ENVELOPE_BYTES:
            raise BrokerUnavailable()
        return _decode_lease(raw.encode("utf-8"))


class _FileProvider:
    def issue(self, locator: str, *, scope: str, audience: str) -> LeasedSecret:
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        descriptor = os.open(locator, flags)
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_ENVELOPE_BYTES:
                raise BrokerUnavailable()
            return _decode_lease(stream.read(_MAX_ENVELOPE_BYTES + 1))


def _timestamp(value) -> float:
    if type(value) in (int, float):
        try:
            if math.isfinite(value):
                return float(value)
        except OverflowError:
            pass
    raise BrokerUnavailable()


@dataclass(frozen=True, slots=True)
class CredentialLease:
    """Credential valid within both the provider expiry and the gateway deadline."""

    secret: str = field(repr=False)
    scope: str
    audience: str = field(repr=False)
    expires_at: float
    delegation: DelegatedAuthority | None = field(default=None, repr=False)
    _deadline: float = field(init=False, repr=False)

    def __post_init__(self):
        if (not isinstance(self.secret, str) or not 1 <= len(self.secret) <= _MAX_TOKEN_LENGTH
                or _VISIBLE_TOKEN.fullmatch(self.secret) is None):
            raise BrokerUnavailable()
        current = _timestamp(now())
        expires_at = min(_timestamp(self.expires_at), current + _MAX_LEASE_SECONDS)
        if self.delegation is not None:
            expires_at = min(expires_at, self.delegation.expires_at)
        if expires_at <= current:
            raise BrokerUnavailable()
        object.__setattr__(self, "expires_at", expires_at)
        object.__setattr__(self, "_deadline", _timestamp(monotonic()) + (expires_at - current))

    def _assert_current(self):
        if _timestamp(now()) >= self.expires_at or _timestamp(monotonic()) >= self._deadline:
            raise BrokerUnavailable()

    def require(self, *, scope: str, audience: str, target: str | None = None) -> None:
        self._assert_current()
        if (self.scope, self.audience) != (scope, audience):
            raise BrokerUnavailable()
        if self.delegation is not None and not self.delegation.permits("store_catalog_lookup", scope, target):
            raise BrokerUnavailable()

    def authorization_headers(self) -> dict[str, str]:
        self._assert_current()
        headers = {"Authorization": f"Bearer {self.secret}"}
        if self.delegation is not None:
            headers.update({"X-SOC-Delegated-Subject": self.delegation.subject,
                            "X-SOC-Delegated-Scope": self.scope})
        return headers


class CredentialBroker:
    def __init__(self, providers: Mapping[str, SecretProvider] | None = None, *, legacy_key: str | None = None):
        self._providers = {"env": _EnvironmentProvider(), "file": _FileProvider(), **(providers or {})}
        self._legacy_key = legacy_key

    def resolve(self, reference: CredentialReference | None, *, scope: str, audience: str,
                delegation: DelegatedAuthority | None = None) -> CredentialLease:
        if delegation is not None and (not isinstance(delegation, DelegatedAuthority)
                or not delegation.permits("store_catalog_lookup", scope, delegation.target)
                or delegation.expires_at <= now()):
            raise BrokerUnavailable()
        if (not isinstance(reference, CredentialReference) or reference.scope != scope
                or not isinstance(scope, str) or scope not in _ALLOWED_SCOPES
                or not isinstance(audience, str) or not audience.isprintable()):
            raise BrokerUnavailable()
        try:
            if not hmac.compare_digest(reference.audience_digest, fingerprint(audience)):
                raise BrokerUnavailable()
            if (reference.provider == "legacy_llm" and reference.locator == "SOC_LLM_UPSTREAM_KEY"
                    and scope in _LLM_SCOPES and self._legacy_key):
                return CredentialLease(self._legacy_key, scope, audience, _timestamp(now()) + _MAX_LEASE_SECONDS)
            if not _valid_locator(reference.provider, reference.locator):
                raise BrokerUnavailable()
            provider = self._providers[reference.provider]
            with private_transport():
                issued = provider.issue(reference.locator, scope=scope, audience=audience)
            if not isinstance(issued, LeasedSecret) or (issued.scope, issued.audience) != (scope, audience):
                raise BrokerUnavailable()
            return CredentialLease(issued.token, scope, audience, issued.expires_at, delegation=delegation)
        except Exception:
            # Provider diagnostics can contain credentials. Leave the exception context here.
            pass
        raise BrokerUnavailable()
