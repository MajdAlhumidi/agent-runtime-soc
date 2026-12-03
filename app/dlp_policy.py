"""Tenant-scoped, immutable versions of the configurable DLP actions."""

from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
import hmac
from types import MappingProxyType

from pydantic import ValidationError

from .errors import SocError
from .identity import require_capability
from .schemas import DLPAction, DLPPolicyActions, DLP_VERSION_MAX
from .security import canonical_json, fingerprint
from .storage.statements import Statement


@dataclass(frozen=True)
class DLPPolicy:
    version: int
    actions: Mapping[str, DLPAction]

    def public(self):
        return {"version": self.version, "actions": dict(self.actions)}


@lru_cache(maxsize=32)
def _parse_policy(version, actions, digest):
    if (type(version) is not int or not 1 <= version <= DLP_VERSION_MAX
            or not isinstance(actions, str) or len(actions) > 512
            or not isinstance(digest, str) or len(digest) != 64 or not digest.isascii()):
        raise SocError("DLP_POLICY_UNAVAILABLE", 503)
    try:
        manifest = DLPPolicyActions.model_validate_json(actions).model_dump()
        if not hmac.compare_digest(fingerprint(manifest), digest):
            raise SocError("DLP_POLICY_UNAVAILABLE", 503)
    except ValidationError as exc:
        raise SocError("DLP_POLICY_UNAVAILABLE", 503) from exc
    return DLPPolicy(version, MappingProxyType(manifest))


def policy_from_session(row):
    """Decode the version selected with a server-derived session snapshot."""
    if row is None:
        raise SocError("DLP_POLICY_UNAVAILABLE", 503)
    return _parse_policy(row["dlp_version"], row["dlp_actions"], row["dlp_digest"])


def current_policy(c):
    return policy_from_session(c.run(Statement.CURRENT_DLP_POLICY).fetchone())


def get_policy(core, operator):
    with core.db.read_store() as c:
        c.begin_snapshot()
        require_capability(c, operator, "read")
        return current_policy(c).public()


def replace_policy(core, operator, update):
    with core.db.write_store() as c:
        require_capability(c, operator, "manage")
        previous = current_policy(c)
        if update.expected_version != previous.version:
            raise SocError("DLP_POLICY_VERSION_CONFLICT", 409)
        actions = update.actions.model_dump()
        if actions == previous.actions:
            return previous.public()
        if previous.version == DLP_VERSION_MAX:
            raise SocError("DLP_POLICY_VERSION_EXHAUSTED", 409)
        version = previous.version + 1
        c.run(Statement.INSERT_DLP_POLICY, (version, canonical_json(actions), fingerprint(actions)))
        core.events.append(c, event_type="data.dlp_policy_changed", source="content_guard",
                           actor_type="operator", actor_id=operator.operator_id,
                           details={"previous_version": previous.version, "version": version,
                                    "changed_classes": sorted(key for key in actions
                                                              if actions[key] != previous.actions[key])})
        return {"version": version, "actions": actions}
