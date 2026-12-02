"""The server owns tenant scope. Requests cannot select a tenant."""

DEFAULT_TENANT = "default"


def current_tenant() -> str:
    return DEFAULT_TENANT
