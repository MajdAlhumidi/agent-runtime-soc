"""Content inspection wired to server-held credentials and DLP."""
from .dlp import credential_shaped, inspect


def classify_content(value, *, extra_secrets=(), leased_secrets=()):
    """Compatibility view of an inspection for metadata rejection paths."""
    return inspect(value, known_secrets=extra_secrets, leased_secrets=leased_secrets).categories


def inspect_dlp(core, value, *, extra_secrets=()):
    return inspect(value, known_secrets=(core.settings.admin_key, core.settings.upstream_key),
                   leased_secrets=extra_secrets)


def inspect_for_core(core, value, *, extra_secrets=()):
    return inspect_dlp(core, value, extra_secrets=extra_secrets).categories


def validate_identifier(value: str):
    if credential_shaped(value):
        raise ValueError("Identifiers must not contain credential material")
    return value
