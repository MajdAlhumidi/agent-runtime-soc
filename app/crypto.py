"""Version one field envelopes. Canonical audit serialization is independent."""
from collections import OrderedDict
from dataclasses import dataclass, field
from functools import lru_cache
import hmac
import json
import os
from threading import Lock

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .key_provider import KeyProvider, KeyUnavailable, validate_key_id


FIELD_V1 = b"SOCE\x01"
KEY_ID_BYTES = 16
TOKEN_BYTES = 32
NONCE_BYTES = 12
TAG_BYTES = 16
TOKEN_START = len(FIELD_V1) + KEY_ID_BYTES
HEADER_BYTES = TOKEN_START + TOKEN_BYTES
FIELD_OVERHEAD = HEADER_BYTES + NONCE_BYTES + TAG_BYTES
NO_TOKEN = bytes(TOKEN_BYTES)


@lru_cache(maxsize=2048)
def _context(*parts):
    return json.dumps(parts, ensure_ascii=True, separators=(",", ":")).encode("ascii")


@dataclass(frozen=True)
class WrappedKeys:
    tenant_id: str
    generation: bytes
    key_id: str
    wrapped: bytes = field(repr=False)
    wrap_version: int = 1

    def aad(self):
        return _context("soc-keyset", self.wrap_version, self.tenant_id, self.generation.hex(), self.key_id)


class DataKeys:
    """A tenant generation holds independent encryption and equality keys."""

    def __init__(self, generation: bytes, material: bytes):
        if len(generation) != KEY_ID_BYTES or not isinstance(material, bytes) or len(material) != 64:
            raise KeyUnavailable("INVALID_DATA_KEY_MATERIAL")
        self.generation = generation
        self._material = material
        self._cipher = AESGCM(material[:32])

    @classmethod
    def generate(cls):
        return cls(os.urandom(KEY_ID_BYTES), AESGCM.generate_key(256) + os.urandom(32))

    def wrap(self, provider: KeyProvider, tenant_id: str, key_id: str) -> WrappedKeys:
        key_id = validate_key_id(key_id)
        metadata = WrappedKeys(tenant_id, self.generation, key_id, b"")
        try:
            wrapped = provider.wrap(key_id, self._material, aad=metadata.aad())
        except KeyUnavailable:
            raise
        except Exception:
            raise KeyUnavailable("KEY_PROVIDER_UNAVAILABLE") from None
        if not isinstance(wrapped, bytes) or not wrapped:
            raise KeyUnavailable("INVALID_WRAPPED_KEY_FORMAT")
        result = WrappedKeys(tenant_id, self.generation, key_id, wrapped)
        recovered = self.unwrap(provider, result)
        if not hmac.compare_digest(self._material, recovered._material):
            raise KeyUnavailable("WRAPPED_KEY_AUTHENTICATION_FAILED")
        return result

    @classmethod
    def unwrap(cls, provider: KeyProvider, metadata: WrappedKeys):
        if not isinstance(metadata.generation, bytes) or len(metadata.generation) != KEY_ID_BYTES:
            raise KeyUnavailable("INVALID_DATA_KEY_GENERATION")
        validate_key_id(metadata.key_id)
        if metadata.wrap_version != 1 or not isinstance(metadata.wrapped, bytes) or not metadata.wrapped:
            raise KeyUnavailable("INVALID_WRAPPED_KEY_FORMAT")
        try:
            material = provider.unwrap(metadata.key_id, metadata.wrapped, aad=metadata.aad())
        except KeyUnavailable:
            raise
        except Exception:
            raise KeyUnavailable("KEY_PROVIDER_UNAVAILABLE") from None
        return cls(metadata.generation, material)

    def lookup(self, context: bytes, value: str) -> bytes:
        if not isinstance(value, str):
            raise KeyUnavailable("INVALID_SENSITIVE_FIELD_TYPE")
        return hmac.digest(self._material[32:], context + value.encode("utf-8"), "sha256")

    def seal(self, tenant_id: str, table: str, column: str, value: str, *, indexed: bool) -> bytes:
        if not isinstance(value, str):
            raise KeyUnavailable("INVALID_SENSITIVE_FIELD_TYPE")
        context = _context("soc-field-v1", tenant_id, table, column)
        token = self.lookup(context, value) if indexed else NO_TOKEN
        nonce = os.urandom(NONCE_BYTES)
        header = FIELD_V1 + self.generation + token
        return header + nonce + self._cipher.encrypt(nonce, value.encode("utf-8"), context + header)

    def open(self, tenant_id: str, table: str, column: str, envelope: bytes) -> str:
        if not is_envelope(envelope) or envelope[len(FIELD_V1):TOKEN_START] != self.generation:
            raise KeyUnavailable("INVALID_FIELD_ENVELOPE")
        header = envelope[:HEADER_BYTES]
        nonce = envelope[HEADER_BYTES:HEADER_BYTES + NONCE_BYTES]
        context = _context("soc-field-v1", tenant_id, table, column)
        try:
            return self._cipher.decrypt(nonce, envelope[HEADER_BYTES + NONCE_BYTES:], context + header).decode("utf-8")
        except (InvalidTag, UnicodeError):
            raise KeyUnavailable("FIELD_AUTHENTICATION_FAILED") from None

    def token(self, tenant_id: str, table: str, column: str, value: str) -> bytes:
        return self.lookup(_context("soc-field-v1", tenant_id, table, column), value)


def is_envelope(value) -> bool:
    return isinstance(value, bytes) and len(value) >= FIELD_OVERHEAD and value.startswith(FIELD_V1)


class KeyCache:
    """Bounded by tenant. A changed wrapped key or generation replaces the cached entry."""

    def __init__(self, provider: KeyProvider, capacity: int = 64):
        self.provider = provider
        self._capacity = capacity
        self._entries: OrderedDict[str, tuple[WrappedKeys, DataKeys]] = OrderedDict()
        self._lock = Lock()

    def get(self, metadata: WrappedKeys) -> DataKeys:
        tenant = metadata.tenant_id
        with self._lock:
            existing = self._entries.pop(tenant, None)
            if existing and existing[0] == metadata:
                keys = existing[1]
            else:
                keys = DataKeys.unwrap(self.provider, metadata)
            self._entries[tenant] = (metadata, keys)
            if len(self._entries) > self._capacity:
                self._entries.popitem(last=False)
            return keys
