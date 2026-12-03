"""Small, conservative content guard for recognized credential material.

This is not a general DLP or prompt-injection classifier. Only category names
are returned; matched text is never returned or logged.
"""
import re


_SECRET_PATTERNS = (
    ("soc_credential", re.compile(r"(?:agk|opk)_[0-9a-f]{32}\.[A-Za-z0-9_-]{43}")),
    ("private_key", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")),
    ("bearer_credential", re.compile(r"\bBearer[ \t]+[A-Za-z0-9_./+=-]{24,}", re.IGNORECASE)),
)


def classify_content(value, *, extra_secrets=(), leased_secrets=()):
    """Inspect strings in a bounded JSON value, returning stable category codes.

    Callers validate input/output sizes first. In particular, no heuristic is
    treated as evidence of intent, and no external classifier receives content.
    """
    categories = set()
    pending = [value]
    known = tuple(secret for secret in extra_secrets if secret and len(secret) >= 24) + tuple(leased_secrets)
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            for category, pattern in _SECRET_PATTERNS:
                if pattern.search(item):
                    categories.add(category)
            if any(secret in item for secret in known):
                categories.add("configured_credential")
        elif isinstance(item, dict):
            pending.extend(item.keys())
            pending.extend(item.values())
        elif isinstance(item, (list, tuple)):
            pending.extend(item)
    return sorted(categories)


def inspect_for_core(core, value, *, extra_secrets=()):
    return classify_content(value, extra_secrets=(core.settings.admin_key, core.settings.upstream_key),
                            leased_secrets=extra_secrets)


def validate_identifier(value: str):
    if classify_content(value):
        raise ValueError("Identifiers must not contain credential material")
    return value
