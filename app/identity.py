"""Local, digest-only operator credentials with explicit capabilities.

Bootstrap access is retained for local recovery and backwards compatibility.
This is local RBAC, not an identity-provider or MFA implementation.
"""
from dataclasses import dataclass
import hmac
from .errors import SocError
from .guardrails import inspect_for_core
from .security import bearer, equal_secret, issue_key, now, secret_digest, split_key


CAPABILITIES = {
    "owner": frozenset({"read", "manage", "respond", "triage", "analyze", "review_policy", "issue_sessions"}),
    "analyst": frozenset({"read", "triage", "analyze", "review_policy"}),
    "responder": frozenset({"read", "respond", "triage"}),
    "viewer": frozenset({"read"}),
    "session_issuer": frozenset({"issue_sessions", "read_sessions"}),
}


@dataclass(frozen=True)
class OperatorPrincipal:
    operator_id: str
    role: str
    bootstrap: bool = False

    @property
    def capabilities(self):
        return CAPABILITIES.get(self.role, frozenset())

    def public(self):
        return {"operator_id": self.operator_id, "role": self.role, "bootstrap": self.bootstrap,
                "capabilities": sorted(self.capabilities)}


def authenticate_operator(core, header):
    token = bearer(header)
    if equal_secret(token, core.settings.admin_key):
        return OperatorPrincipal("bootstrap", "owner", True)
    parts = split_key(token, prefix="opk_")
    if parts:
        key_id, secret = parts
        with core.db.read() as c:
            row = c.execute("SELECT * FROM operator_credentials WHERE operator_id=?", (key_id,)).fetchone()
            if (row and hmac.compare_digest(row["secret_digest"], secret_digest(secret))
                    and row["revoked_at"] is None and row["expires_at"] > now() and row["role"] in CAPABILITIES):
                return OperatorPrincipal(key_id, row["role"])
    core.audit_unauthenticated("ADMIN_AUTH_REQUIRED")
    raise SocError("AUTH_REQUIRED", 401)


def operator_active(c, operator):
    if not isinstance(operator, OperatorPrincipal):
        return False
    if operator.bootstrap:
        return operator.operator_id == "bootstrap" and operator.role == "owner"
    return c.execute("""SELECT 1 FROM operator_credentials WHERE operator_id=? AND role=?
                         AND revoked_at IS NULL AND expires_at>?""",
                     (operator.operator_id, operator.role, now())).fetchone() is not None


def require_capability(c, operator, capability):
    """Recheck revocation and role inside the same transaction as a mutation."""
    if not operator_active(c, operator):
        raise SocError("AUTH_REQUIRED", 401)
    if capability not in operator.capabilities:
        raise SocError("OPERATOR_PERMISSION_REQUIRED", 403)


def require_session_scope(c, operator, agent_id):
    if operator.role == "session_issuer" and not c.execute(
        "SELECT 1 FROM session_issuer_agents WHERE operator_id=? AND agent_id=?",
        (operator.operator_id, agent_id),
    ).fetchone():
        raise SocError("OPERATOR_PERMISSION_REQUIRED", 403)


def list_operators(core, operator):
    with core.db.read() as c:
        require_capability(c, operator, "manage")
        rows = c.execute("""SELECT operator_id,label,role,created_at,expires_at,revoked_at
                            FROM operator_credentials ORDER BY created_at DESC""").fetchall()
        scopes = {}
        for scope in c.execute("SELECT operator_id,agent_id FROM session_issuer_agents ORDER BY agent_id"):
            scopes.setdefault(scope["operator_id"], []).append(scope["agent_id"])
        result = [credential_status(row) for row in rows]
        for entry in result:
            if entry["role"] == "session_issuer":
                entry["allowed_agent_ids"] = scopes.get(entry["operator_id"], [])
        return result


def credential_status(row):
    result = dict(row)
    result["status"] = "revoked" if row["revoked_at"] is not None else (
        "expired" if row["expires_at"] <= now() else "active")
    return result


def issue_operator(core, operator, data):
    if inspect_for_core(core, data.label):
        raise SocError("SENSITIVE_METADATA_BLOCKED", 422)
    key_id, token, digest = issue_key(prefix="opk_")
    created = now()
    expires = created + data.ttl_seconds
    with core.db.write() as c:
        require_capability(c, operator, "manage")
        allowed = sorted(set(data.allowed_agent_ids or ()))
        for agent_id in allowed:
            if not c.execute("SELECT 1 FROM agents WHERE agent_id=?", (agent_id,)).fetchone():
                raise SocError("AGENT_NOT_FOUND", 404)
        c.execute("INSERT INTO operator_credentials VALUES(?,?,?,?,?,?,NULL)",
                  (key_id, data.label, data.role, digest, created, expires))
        c.executemany("INSERT INTO session_issuer_agents VALUES(?,?)", ((key_id, agent_id) for agent_id in allowed))
        scope = {"allowed_agent_ids": allowed} if allowed else {}
        core.events.append(c, event_type="operator.credential_issued", source="identity", actor_type="operator",
                           actor_id=operator.operator_id,
                           details={"operator_id": key_id, "role": data.role, "expires_at": expires, **scope})
    return {"operator_id": key_id, "operator_token": token, "role": data.role, "expires_at": expires, **scope}


def revoke_operator(core, operator, operator_id):
    with core.db.write() as c:
        require_capability(c, operator, "manage")
        row = c.execute("SELECT revoked_at FROM operator_credentials WHERE operator_id=?", (operator_id,)).fetchone()
        if not row:
            raise SocError("OPERATOR_NOT_FOUND", 404)
        if row["revoked_at"] is None:
            c.execute("UPDATE operator_credentials SET revoked_at=? WHERE operator_id=?", (now(), operator_id))
            core.events.append(c, event_type="operator.credential_revoked", source="identity", actor_type="operator",
                               actor_id=operator.operator_id, details={"operator_id": operator_id})
    return {"operator_id": operator_id, "revoked": True}
