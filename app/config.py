from collections.abc import Mapping
from dataclasses import dataclass, field
import json
from types import MappingProxyType
import os
from pathlib import Path
import re
from urllib.parse import urlsplit

from .actions import MCP_SERVER_ID_PATTERN
from .credential_broker import CredentialReference, parse_reference
from .delegation import ResourceGrant, configure_resources
from .policy_validation import URLPolicy
from .security import fingerprint
from .key_provider import INITIAL_LOCAL_KEY, validate_key_id


def _https_endpoint(value, *, completion=False):
    try:
        url = urlsplit(value)
        if (url.scheme == "https" and url.hostname and not url.username and not url.password
                and not url.query and not url.fragment and not any(char.isspace() for char in value)
                and url.path and (not completion or url.path.endswith("/chat/completions"))):
            # Accessing .port also rejects malformed or out-of-range port numbers.
            if url.port is None or url.port > 0:
                return
    except ValueError:
        pass
    raise ValueError("Configure a fixed HTTPS endpoint without credentials, query or fragment")


def _mcp_endpoint(value, production):
    try:
        if not isinstance(value, str) or len(value) > 512 or "?" in value or "#" in value:
            raise ValueError
        url = urlsplit(value)
        loopback = url.hostname in {"127.0.0.1", "::1"}
        if not url.hostname or not url.path or (
            url.scheme != "https" and not (url.scheme == "http" and loopback and not production)
        ):
            raise ValueError
        rule = URLPolicy(hosts=[url.hostname], schemes=[url.scheme],
                         ports=[url.port] if url.port is not None else None,
                         allow_ip_literals=loopback and not production)
        if rule.permits(value):
            return
    except (TypeError, ValueError):
        pass
    raise ValueError("Configure a fixed HTTPS MCP endpoint or explicit local loopback HTTP")


@dataclass(frozen=True)
class Settings:
    db_path: Path
    admin_key: str = field(repr=False)
    upstream_url: str | None = None
    upstream_key: str | None = field(default=None, repr=False)
    upstream_model: str | None = None
    enable_external_llm: bool = False
    enable_external_analyst: bool = False
    approval_ttl: int = 300
    request_timeout: float = 15.0
    upstream_secret_ref: str | None = field(default=None, repr=False)
    analyst_secret_ref: str | None = field(default=None, repr=False)
    catalogue_url: str | None = None
    catalogue_secret_ref: str | None = field(default=None, repr=False)
    trusted_gateway_host: str | None = None
    deployment_mode: str = "local"
    policy_operator_subjects: Mapping[str, str] = field(default_factory=dict, repr=False)
    mcp_endpoints: Mapping[str, str] = field(default_factory=dict, repr=False)
    mcp_endpoint_digests: Mapping[str, str] = field(init=False, repr=False)
    data_key_id: str = INITIAL_LOCAL_KEY
    delegation_resources: Mapping[str, ResourceGrant] = field(default_factory=dict, repr=False)

    @property
    def production(self):
        return self.deployment_mode == "production"

    def __post_init__(self):
        validate_key_id(self.data_key_id)
        if len(self.admin_key) < 32:
            raise ValueError("Configure SOC_ADMIN_KEY with at least 32 characters")
        if not 1 <= self.approval_ttl <= 900:
            raise ValueError("Approval lifetime must be between 1 and 900 seconds")
        if not 0 < self.request_timeout <= 60:
            raise ValueError("Invalid upstream timeout")
        if self.enable_external_llm or self.enable_external_analyst:
            if not (self.upstream_url and self.upstream_model):
                raise ValueError("External inference requires an explicit endpoint and model")
            _https_endpoint(self.upstream_url, completion=True)
        if bool(self.catalogue_url) != bool(self.catalogue_secret_ref):
            raise ValueError("Set the catalogue endpoint and credential reference together")
        if self.catalogue_url:
            _https_endpoint(self.catalogue_url)
        if self.trusted_gateway_host and (len(self.trusted_gateway_host) > 253
                or not re.fullmatch(r"[a-z0-9]+(?:[.-][a-z0-9]+)*", self.trusted_gateway_host)):
            raise ValueError("Configure one exact trusted gateway hostname")
        if self.deployment_mode not in {"local", "production"}:
            raise ValueError("Set SOC_DEPLOYMENT_MODE to local or production")
        subjects = self.policy_operator_subjects
        if (not isinstance(subjects, Mapping) or len(subjects) > 256
                or any(not isinstance(key, str) or not re.fullmatch(r"[a-f0-9]{32}", key)
                       or not isinstance(subject, str) or not re.fullmatch(r"[a-z][a-z0-9_.-]{0,63}", subject)
                       for key, subject in subjects.items())):
            raise ValueError("Invalid policy operator subject configuration")
        object.__setattr__(self, "policy_operator_subjects", MappingProxyType(dict(subjects)))
        endpoints = self.mcp_endpoints
        if (not isinstance(endpoints, Mapping) or len(endpoints) > 16
                or any(not isinstance(key, str) or not re.fullmatch(MCP_SERVER_ID_PATTERN, key) for key in endpoints)):
            raise ValueError("Invalid MCP endpoint configuration")
        for endpoint in endpoints.values():
            _mcp_endpoint(endpoint, self.production)
        object.__setattr__(self, "mcp_endpoints", MappingProxyType(dict(endpoints)))
        object.__setattr__(self, "mcp_endpoint_digests", MappingProxyType({
            key: fingerprint(value) for key, value in endpoints.items()
        }))
        object.__setattr__(self, "delegation_resources", configure_resources(self.delegation_resources))
        self.credential_references()

    def credential_references(self) -> dict[str, CredentialReference]:
        refs = {}
        for enabled, scope, spec in (
            (self.enable_external_llm, "llm.inference", self.upstream_secret_ref),
            (self.enable_external_analyst, "llm.analyst", self.analyst_secret_ref),
        ):
            if not enabled:
                continue
            if spec:
                refs[scope] = parse_reference(spec, scope=scope, audience=self.upstream_url)
            elif self.upstream_key:
                refs[scope] = CredentialReference(scope, "legacy_llm", "SOC_LLM_UPSTREAM_KEY",
                                                  fingerprint(self.upstream_url))
            else:
                raise ValueError("Configure the credential reference for the enabled inference scope")
        if self.catalogue_secret_ref:
            scope = "catalogue.read"
            refs[scope] = parse_reference(self.catalogue_secret_ref, scope=scope, audience=self.catalogue_url)
        return refs

    @classmethod
    def from_env(cls):
        try:
            subjects = json.loads(os.getenv("SOC_POLICY_OPERATOR_SUBJECTS") or "{}")
        except (ValueError, RecursionError):
            raise ValueError("Invalid policy operator subject configuration") from None
        try:
            mcp_endpoints = json.loads(os.getenv("SOC_MCP_ENDPOINTS") or "{}")
        except (ValueError, RecursionError):
            raise ValueError("Invalid MCP endpoint configuration") from None
        try:
            resources = os.getenv("SOC_DELEGATION_RESOURCES") or "{}"
            if len(resources) > 262144:
                raise ValueError
            delegation_resources = json.loads(resources)
        except (ValueError, RecursionError):
            raise ValueError("Invalid delegated resource registry") from None
        return cls(
            db_path=Path(os.getenv("SOC_DB_PATH", "data/soc.sqlite3")),
            admin_key=os.getenv("SOC_ADMIN_KEY", ""),
            upstream_url=os.getenv("SOC_LLM_UPSTREAM_URL"),
            upstream_key=os.getenv("SOC_LLM_UPSTREAM_KEY"),
            upstream_model=os.getenv("SOC_LLM_UPSTREAM_MODEL"),
            enable_external_llm=os.getenv("SOC_ENABLE_EXTERNAL_LLM") == "1",
            enable_external_analyst=os.getenv("SOC_ENABLE_EXTERNAL_ANALYST") == "1",
            upstream_secret_ref=os.getenv("SOC_LLM_SECRET_REF"),
            analyst_secret_ref=os.getenv("SOC_ANALYST_LLM_SECRET_REF"),
            catalogue_url=os.getenv("SOC_CATALOGUE_URL"),
            catalogue_secret_ref=os.getenv("SOC_CATALOGUE_SECRET_REF"),
            trusted_gateway_host=os.getenv("SOC_TRUSTED_GATEWAY_HOST"),
            deployment_mode=os.getenv("SOC_DEPLOYMENT_MODE", "production"),
            policy_operator_subjects=subjects,
            mcp_endpoints=mcp_endpoints,
            data_key_id=os.getenv("SOC_DATA_KEY_ID", INITIAL_LOCAL_KEY),
            delegation_resources=delegation_resources,
        )
