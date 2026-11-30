import hashlib
import hmac
import json
import secrets
import time
import uuid
from typing import Any
from urllib.parse import urlsplit


def new_id() -> str:
    return uuid.uuid4().hex


def now() -> float:
    return time.time()


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def fingerprint(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def secret_digest(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def issue_key(*, prefix="agk_") -> tuple[str, str, str]:
    key_id = new_id()
    secret = secrets.token_urlsafe(32)
    return key_id, f"{prefix}{key_id}.{secret}", secret_digest(secret)


def split_key(token: str, *, prefix="agk_") -> tuple[str, str] | None:
    if len(token) > 160 or not token.startswith(prefix) or token.count(".") != 1:
        return None
    key_id, secret = token[len(prefix):].split(".")
    if len(key_id) != 32 or any(c not in "0123456789abcdef" for c in key_id) or len(secret) != 43:
        return None
    if any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for c in secret):
        return None
    return key_id, secret


def bearer(header: str | None) -> str:
    if not header or len(header) > 512:
        return ""
    scheme, separator, token = header.partition(" ")
    return token if separator and scheme.lower() == "bearer" else ""


def equal_secret(a: str, b: str) -> bool:
    return hmac.compare_digest(secret_digest(a), secret_digest(b))


def local_url(value: str) -> str:
    """The shipped SDK and MCP demo accept an explicit loopback origin only."""
    url = urlsplit(value)
    if (url.scheme != "http" or url.hostname not in {"127.0.0.1", "localhost"} or not url.port
            or url.username or url.password or url.path not in {"", "/"} or url.query or url.fragment):
        raise ValueError("MVP connector requires an explicit local SOC origin")
    return value.rstrip("/")
