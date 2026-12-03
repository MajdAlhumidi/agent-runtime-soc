"""Server-held grants, resource ownership checks and attenuated tool authority."""
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .errors import SocError
from .identity import delegation_issuer_active, require_session_scope
from .security import canonical_json, fingerprint, new_id
from .storage.statements import Statement


Scope = Literal["catalogue.read", "catalogue.discount", "memory.read", "memory.write"]
Subject = Annotated[str, Field(strict=True, min_length=8, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]*$")]
SessionID = Annotated[str, Field(strict=True, min_length=1, max_length=80, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]*$")]
Expiry = Annotated[float, Field(strict=True, gt=0, allow_inf_nan=False)]
Scopes = Annotated[tuple[Scope, ...], Field(min_length=1, max_length=4)]
MAX_DELEGATION_SECONDS = 604800
MAX_DELEGATION_DEPTH = 4
TOOL_SCOPES = MappingProxyType({
    "catalog_lookup": "catalogue.read",
    "store_catalog_lookup": "catalogue.read",
    "discount_apply": "catalogue.discount",
})
MEMORY_TARGET = "demo_memory"
MEMORY_SCOPES = MappingProxyType({
    "memory_read": "memory.read",
    "memory_write": "memory.write",
    "memory_delete": "memory.write",
})


class _SubjectScopes(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    end_user_id: Subject = Field(repr=False)
    scopes: Scopes = Field(repr=False)

    @model_validator(mode="after")
    def unique_scopes(self):
        if len(set(self.scopes)) != len(self.scopes):
            raise ValueError("Delegated scopes must be unique")
        return self


class DelegationRequest(_SubjectScopes):
    expires_at: Expiry
    parent_session_id: SessionID | None = None


class DelegatedGrant(DelegationRequest):
    issuer_id: SessionID = Field(repr=False)
    nonce: Annotated[str, Field(pattern=r"^[a-f0-9]{32}$", repr=False)]


class ResourceGrant(_SubjectScopes):
    """A host-enrolled subject and its scopes for one resource."""


class StoredDelegation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    session_id: SessionID
    root_session_id: SessionID
    grant: DelegatedGrant = Field(repr=False)


def configure_resources(resources: Mapping):
    if not isinstance(resources, Mapping) or len(resources) > 1024:
        raise ValueError("Invalid delegated resource registry")
    configured = {}
    try:
        for key, grant in resources.items():
            tool, separator, target = key.partition(":") if isinstance(key, str) else ("", "", "")
            if not separator or tool not in TOOL_SCOPES or not _resource_target(target):
                raise ValueError
            item = ResourceGrant.model_validate(grant)
            if TOOL_SCOPES[tool] not in item.scopes:
                raise ValueError
            configured[key] = item
    except (ValueError, TypeError):
        raise ValueError("Invalid delegated resource registry") from None
    return MappingProxyType(configured)


def _resource_target(value):
    return (1 <= len(value) <= 80 and value.isascii() and value[0].isalnum()
            and all(character.isalnum() or character in "_.:-" for character in value))


@dataclass(frozen=True, slots=True)
class GrantRecord:
    grant: DelegatedGrant = field(repr=False)
    root_session_id: str
    revoked: bool


@dataclass(frozen=True, slots=True)
class LiveDelegation:
    record: GrantRecord
    ancestors: tuple = field(repr=False)


@dataclass(frozen=True, slots=True)
class DelegatedAuthority:
    subject: str = field(repr=False)
    issuer_id: str = field(repr=False)
    scopes: frozenset[str] = field(repr=False)
    tool: str
    target: str
    expires_at: float
    binding: str = field(repr=False)
    requires_approval: bool = False

    def permits(self, tool, scope, target):
        return self.tool == tool and self.target == target and scope in self.scopes


def is_delegated(session):
    # Sessions read by historic migration fixtures have the pre-0012 row shape.
    return session is not None and "has_delegation" in session.keys() and session["has_delegation"] == 1


def delegation_record(c, session):
    if not is_delegated(session):
        raise SocError("DELEGATION_CONTEXT_CHANGED", 403)
    row = c.run(Statement.SESSION_DELEGATION, (session["session_id"],)).fetchone()
    if row is None:
        raise SocError("DELEGATION_CONTEXT_CHANGED", 403)
    try:
        stored = StoredDelegation.model_validate_json(row["grant"])
        grant = stored.grant
        if (stored.session_id != session["session_id"] or stored.root_session_id != row["root_session_id"]
                or grant.parent_session_id != row["parent_session_id"]):
            raise ValueError
    except (ValueError, TypeError):
        raise SocError("DELEGATION_CONTEXT_CHANGED", 403) from None
    return GrantRecord(grant, row["root_session_id"], row["root_revoked_at"] is not None)


def _live_record(c, session, captured, record=None):
    record = record if record is not None else delegation_record(c, session)
    if record.revoked or not delegation_issuer_active(c, record.grant.issuer_id, session["agent_id"], captured):
        raise SocError("DELEGATION_REVOKED", 403)
    if record.grant.expires_at <= captured:
        raise SocError("DELEGATION_EXPIRED", 403)
    return record


def live_delegation(core, c, session, captured, *, record=None):
    if not is_delegated(session):
        return None
    child = root = _live_record(c, session, captured, record)
    ancestors = []
    while child.grant.parent_session_id is not None:
        if len(ancestors) >= MAX_DELEGATION_DEPTH - 1:
            raise SocError("DELEGATION_HANDOFF_DENIED", 403)
        parent_id = child.grant.parent_session_id
        row = c.run(Statement.SESSION_BY_ID, (parent_id,)).fetchone()
        if row is None:
            raise SocError("DELEGATION_HANDOFF_DENIED", 403)
        parent = core._session(c, row["agent_id"], parent_id)
        if parent is None or parent["status"] != "active" or parent["expires_at"] <= captured:
            raise SocError("DELEGATION_HANDOFF_DENIED", 403)
        ancestor = _live_record(c, parent, captured)
        _check_handoff(child.grant, ancestor.grant, parent["expires_at"])
        ancestors.append((parent, ancestor.grant))
        child = ancestor
    return LiveDelegation(root, tuple(ancestors))


def _check_handoff(child, parent, parent_expiry):
    if (child.end_user_id != parent.end_user_id or not set(child.scopes) <= set(parent.scopes)
            or child.expires_at > min(parent.expires_at, parent_expiry)):
        raise SocError("DELEGATION_HANDOFF_DENIED", 403)


def prepare_delegation(core, c, data, operator, previous, captured):
    request = data.delegation
    previous_bound = is_delegated(previous)
    if previous is not None and previous_bound != (request is not None):
        raise SocError("DELEGATION_BINDING_CHANGED", 409)
    if request is None:
        return None, None, True
    if not captured < request.expires_at <= captured + MAX_DELEGATION_SECONDS:
        raise SocError("DELEGATION_EXPIRY_INVALID", 422)
    grant = DelegatedGrant(**request.model_dump(), issuer_id=operator.operator_id, nonce=new_id())
    root_id, reusable = None, False
    if previous_bound:
        prior = delegation_record(c, previous)
        if prior.revoked:
            raise SocError("DELEGATION_REVOKED", 403)
        before = prior.grant
        if (grant.end_user_id != before.end_user_id or grant.issuer_id != before.issuer_id
                or grant.parent_session_id != before.parent_session_id or not set(grant.scopes) <= set(before.scopes)):
            raise SocError("DELEGATION_BINDING_CHANGED", 409)
        root_id = prior.root_session_id
        reusable = set(grant.scopes) == set(before.scopes) and grant.expires_at == before.expires_at
    if grant.parent_session_id is not None:
        row = c.run(Statement.SESSION_BY_ID, (grant.parent_session_id,)).fetchone()
        if row is None or not is_delegated(row):
            raise SocError("DELEGATION_HANDOFF_DENIED", 403)
        require_session_scope(c, operator, row["agent_id"])
        parent = core._session(c, row["agent_id"], row["session_id"])
        if parent is None or parent["status"] != "active" or parent["expires_at"] <= captured:
            raise SocError("DELEGATION_HANDOFF_DENIED", 403)
        # Closing the parent as part of this rollover cannot create a live child.
        if previous is not None and previous["session_id"] == parent["session_id"]:
            raise SocError("DELEGATION_HANDOFF_DENIED", 403)
        live = live_delegation(core, c, parent, captured)
        if len(live.ancestors) >= MAX_DELEGATION_DEPTH - 1:
            raise SocError("DELEGATION_HANDOFF_DENIED", 403)
        _check_handoff(grant, live.record.grant, parent["expires_at"])
        for ancestor, _ in ((parent, live.record.grant), *live.ancestors):
            try:
                policy = core._manifest(ancestor)
            except ValueError:
                raise SocError("DELEGATION_HANDOFF_DENIED", 403) from None
            for scope in grant.scopes:
                if not any(scope_for_action(rule.kind, rule.name) == scope
                           and scope in rule.delegated_scopes and ancestor["approved_task"] in rule.tasks
                           for rule in policy.rules):
                    raise SocError("DELEGATION_HANDOFF_DENIED", 403)
    return grant, root_id, reusable


def attach_delegation(c, session_id, grant, root_id):
    stored = StoredDelegation(session_id=session_id, root_session_id=root_id or session_id, grant=grant)
    inserted = c.run(Statement.INSERT_SESSION_DELEGATION,
          (session_id, stored.root_session_id, grant.parent_session_id, canonical_json(stored.model_dump())))
    marked = c.run(Statement.MARK_SESSION_DELEGATED, (session_id,))
    if inserted.rowcount != 1 or marked.rowcount != 1:
        raise SocError("DELEGATION_CONTEXT_CHANGED", 503)


def revoke_delegation(c, session, captured):
    record = delegation_record(c, session)
    return c.run(Statement.REVOKE_SESSION_DELEGATION, (captured, record.root_session_id)).rowcount == 1


def intersect_scopes(agent_scopes, user_scopes, resource_scopes):
    return frozenset(agent_scopes).intersection(user_scopes, resource_scopes)


def protected_resource(core, kind, tool, target):
    return kind == "tool" and f"{tool}:{target}" in core.settings.delegation_resources


def scope_for_action(kind, name):
    if kind == "tool":
        return TOOL_SCOPES.get(name)
    if kind == "memory":
        return MEMORY_SCOPES.get(name)
    return None


def execution_authority(core, session, action, rule, live):
    """Compute authority for the exact action and resource in the caller's snapshot."""
    if live is None:
        if (rule is not None and rule.delegated_scopes) or protected_resource(core, action.kind, action.name, action.target):
            raise SocError("DELEGATION_REQUIRED", 403)
        return None
    grant = live.record.grant
    required = scope_for_action(action.kind, action.name)
    if required is None:
        raise SocError("DELEGATED_ACTION_UNSUPPORTED", 403)
    if action.kind == "memory":
        if action.target != MEMORY_TARGET:
            raise SocError("DELEGATED_RESOURCE_DENIED", 403)
        # This resource is the current lease's own subject-bound namespace.
        resource_scopes = (required,)
    else:
        resource = core.settings.delegation_resources.get(f"{action.name}:{action.target}")
        if resource is None or resource.end_user_id != grant.end_user_id:
            raise SocError("DELEGATED_RESOURCE_DENIED", 403)
        resource_scopes = resource.scopes
    scopes = intersect_scopes(rule.delegated_scopes if rule is not None else (), grant.scopes, resource_scopes)
    if required not in scopes:
        raise SocError("DELEGATED_SCOPE_DENIED", 403)

    from .actions import tool_destination
    from .provenance import external_egress, policy_restriction, session_mask

    upstream = []
    expires = min(grant.expires_at, session["expires_at"])
    approval = False
    for parent, parent_grant in live.ancestors:
        parent_rule = core._rule(parent, action)
        scopes = intersect_scopes(parent_rule.delegated_scopes if parent_rule is not None else (), scopes, parent_grant.scopes)
        if required not in scopes:
            raise SocError("DELEGATION_HANDOFF_DENIED", 403)
        # Stateful parent quota/sequence counters cannot account for child effects.
        parameters = parent_rule.parameter_policy
        if (parent_rule.sequence_policy is not None or (parameters is not None and
                (parameters.rate_limit is not None or parameters.denial(action.arguments, tool_destination(core.settings, action.name))))):
            raise SocError("DELEGATION_HANDOFF_DENIED", 403)
        restriction = policy_restriction(parent_rule, session_mask(parent),
                                         outbound=external_egress(action.kind, action.name, action.target))
        if restriction is not None and restriction.decision == "DENY":
            raise SocError("DELEGATION_HANDOFF_DENIED", 403)
        approval = approval or parent_rule.require_approval or restriction is not None
        expires = min(expires, parent["expires_at"], parent_grant.expires_at)
        upstream.append((parent_grant.nonce, parent["policy_version"], parent["digest"]))
    binding = fingerprint({"nonce": grant.nonce, "subject": grant.end_user_id, "issuer": grant.issuer_id,
                           "tool": action.name, "target": action.target, "scopes": sorted(scopes),
                           "parents": upstream, "requires_approval": approval})
    return DelegatedAuthority(grant.end_user_id, grant.issuer_id, scopes, action.name, action.target, expires, binding, approval)
