import hmac
import json
from dataclasses import dataclass
from pydantic import ValidationError
from .actions import action_cost, normalize_action, review_details, TOOL_MODELS, tool_definition
from .config import Settings
from .db import Database
from .errors import SocError
from .events import EventCollector
from .guardrails import inspect_for_core
from .identity import authenticate_operator, require_capability, require_session_scope, credential_status
from .response import apply_budget_containment
from .schemas import (ActionRequest, AgentCreate, AgentSecurityContext, PolicyDecision,
                      PolicyManifest, SessionCreate, ToolOutcome, RuntimeObservation)
from .security import (bearer, canonical_json, fingerprint, issue_key,
                       new_id, now, secret_digest, split_key)


@dataclass(frozen=True)
class Principal:
    agent_id: str
    key_id: str


@dataclass(frozen=True)
class Authorization:
    decision: PolicyDecision
    dispatch: bool = False


def session_status(row, captured):
    if row["status"] == "frozen" and row["conversation_digest"] is not None:
        return "frozen"
    return "closed" if row["expires_at"] <= captured else row["status"]


class SecurityCore:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.db = Database(settings.db_path)
        self.events = EventCollector()
        self.db.initialize()

    def audit_unauthenticated(self, reason: str, event_type: str = "auth.rejected"):
        with self.db.write() as c:
            self.events.append(c, event_type=event_type, source="security_core", actor_type="unauthenticated", reason_code=reason)

    def authenticate_admin(self, header: str | None):
        return authenticate_operator(self, header)

    def authenticate_agent(self, header: str | None) -> Principal:
        parts = split_key(bearer(header))
        if parts:
            key_id, secret = parts
            with self.db.read() as c:
                row = c.execute("SELECT k.*,a.status FROM credentials k JOIN agents a ON a.agent_id=k.agent_id WHERE key_id=?", (key_id,)).fetchone()
                if (row and hmac.compare_digest(row["secret_digest"], secret_digest(secret))
                        and row["revoked_at"] is None and row["expires_at"] > now() and row["status"] == "active"):
                    return Principal(row["agent_id"], key_id)
        self.audit_unauthenticated("AGENT_AUTH_REQUIRED")
        raise SocError("AUTH_REQUIRED", 401)

    @staticmethod
    def _principal_active(c, principal: Principal):
        return c.execute("""SELECT 1 FROM credentials k JOIN agents a ON a.agent_id=k.agent_id
            WHERE k.key_id=? AND k.agent_id=? AND k.revoked_at IS NULL AND k.expires_at>? AND a.status='active'""",
                         (principal.key_id, principal.agent_id, now())).fetchone() is not None

    @staticmethod
    def _session(c, agent_id, session_id):
        return c.execute("""SELECT s.*,a.policy_version,a.integrations,p.manifest,p.digest FROM sessions s
            JOIN agents a ON a.agent_id=s.agent_id JOIN policies p ON p.agent_id=a.agent_id AND p.version=a.policy_version
            WHERE s.session_id=? AND s.agent_id=?""", (session_id, agent_id)).fetchone()

    @staticmethod
    def _context(row):
        return AgentSecurityContext(agent_id=row["agent_id"], session_id=row["session_id"], task_id=row["task_id"],
                                    approved_task=row["approved_task"], policy_version=row["policy_version"],
                                    policy_digest=row["digest"], status=session_status(row, now()), budget_limit=row["budget_limit"],
                                    budget_used=row["budget_used"], integrations=json.loads(row["integrations"]))

    def _issue_credential(self, c, agent_id, ttl, operator):
        key_id, token, digest = issue_key()
        expiration = now() + ttl
        c.execute("INSERT INTO credentials(key_id,agent_id,secret_digest,created_at,expires_at) VALUES(?,?,?,?,?)",
                  (key_id, agent_id, digest, now(), expiration))
        self.events.append(c, event_type="credential.issued", source="registry", actor_type="operator", actor_id=operator.operator_id, agent_id=agent_id,
                           details={"credential_id": key_id, "expires_at": expiration})
        return {"key_id": key_id, "agent_token": token, "expires_at": expiration}

    def register(self, data: AgentCreate, operator):
        agent_id = new_id()
        manifest = data.policy.model_dump(mode="json")
        if inspect_for_core(self, data.model_dump(mode="json")):
            raise SocError("SENSITIVE_METADATA_BLOCKED", 422)
        with self.db.write() as c:
            require_capability(c, operator, "manage")
            c.execute("INSERT INTO agents VALUES(?,?,?,?,?,?,?)", (agent_id, data.name, data.framework,
                      canonical_json(sorted(set(data.integrations))), "active", 1, now()))
            c.execute("INSERT INTO policies VALUES(?,?,?,?,?)", (agent_id, 1, canonical_json(manifest), fingerprint(manifest), now()))
            self.events.append(c, event_type="agent.registered", source="registry", actor_type="operator", actor_id=operator.operator_id, agent_id=agent_id, policy_version=1)
            credential = self._issue_credential(c, agent_id, data.credential_ttl_seconds, operator)
        return {"agent_id": agent_id, "name": data.name, "policy_version": 1, **credential}

    def add_credential(self, agent_id: str, ttl: int, operator):
        with self.db.write() as c:
            require_capability(c, operator, "manage")
            if not c.execute("SELECT 1 FROM agents WHERE agent_id=? AND status='active'", (agent_id,)).fetchone():
                raise SocError("AGENT_NOT_FOUND", 404)
            return self._issue_credential(c, agent_id, ttl, operator)

    def revoke(self, key_id: str, operator):
        with self.db.write() as c:
            require_capability(c, operator, "manage")
            row = c.execute("SELECT agent_id,revoked_at FROM credentials WHERE key_id=?", (key_id,)).fetchone()
            if not row:
                raise SocError("CREDENTIAL_NOT_FOUND", 404)
            if row["revoked_at"] is None:
                c.execute("UPDATE credentials SET revoked_at=? WHERE key_id=?", (now(), key_id))
                self.events.append(c, event_type="credential.revoked", source="registry", actor_type="operator",
                                   actor_id=operator.operator_id, agent_id=row["agent_id"], details={"credential_id": key_id})
        return {"key_id": key_id, "revoked": True}

    def list_credentials(self, agent_id, operator):
        with self.db.read() as c:
            require_capability(c, operator, "manage")
            if not c.execute("SELECT 1 FROM agents WHERE agent_id=?", (agent_id,)).fetchone():
                raise SocError("AGENT_NOT_FOUND", 404)
            rows = c.execute("SELECT key_id,agent_id,created_at,expires_at,revoked_at FROM credentials WHERE agent_id=? ORDER BY created_at DESC", (agent_id,)).fetchall()
            return [credential_status(row) for row in rows]

    def rotate_credential(self, key_id, ttl, operator):
        with self.db.write() as c:
            require_capability(c, operator, "manage")
            row = c.execute("""SELECT k.*,a.status FROM credentials k JOIN agents a USING(agent_id)
                               WHERE key_id=?""", (key_id,)).fetchone()
            if not row or row["revoked_at"] is not None or row["status"] != "active":
                raise SocError("CREDENTIAL_NOT_AVAILABLE", 409)
            c.execute("UPDATE credentials SET revoked_at=? WHERE key_id=?", (now(), key_id))
            replacement = self._issue_credential(c, row["agent_id"], ttl, operator)
            self.events.append(c, event_type="credential.rotated", source="registry", actor_type="operator",
                actor_id=operator.operator_id, agent_id=row["agent_id"],
                details={"old_credential_id":key_id,"new_credential_id":replacement["key_id"]})
            return {**replacement, "agent_id":row["agent_id"], "revoked_key_id":key_id}

    def set_policy(self, agent_id, policy: PolicyManifest, operator):
        manifest = policy.model_dump(mode="json")
        if inspect_for_core(self, manifest):
            raise SocError("SENSITIVE_METADATA_BLOCKED", 422)
        with self.db.write() as c:
            require_capability(c, operator, "manage")
            row = c.execute("SELECT policy_version FROM agents WHERE agent_id=?", (agent_id,)).fetchone()
            if not row:
                raise SocError("AGENT_NOT_FOUND", 404)
            version = row["policy_version"] + 1
            c.execute("INSERT INTO policies VALUES(?,?,?,?,?)", (agent_id, version, canonical_json(manifest), fingerprint(manifest), now()))
            c.execute("UPDATE agents SET policy_version=? WHERE agent_id=?", (version, agent_id))
            self.events.append(c, event_type="policy.updated", source="registry", actor_type="operator", actor_id=operator.operator_id,
                               agent_id=agent_id, policy_version=version, reason_code="OWNER_DIRECT_UPDATE")
        return {"agent_id": agent_id, "policy_version": version}

    def create_session(self, data: SessionCreate, operator):
        if inspect_for_core(self, data.model_dump(mode="json")):
            raise SocError("SENSITIVE_METADATA_BLOCKED", 422)
        conversation = data.external_conversation_id
        digest = fingerprint({"agent_id": data.agent_id, "external_conversation_id": conversation}) if conversation is not None else None
        with self.db.write() as c:
            require_capability(c, operator, "issue_sessions")
            require_session_scope(c, operator, data.agent_id)
            agent = c.execute("SELECT status FROM agents WHERE agent_id=?", (data.agent_id,)).fetchone()
            if not agent or agent["status"] != "active":
                raise SocError("AGENT_NOT_FOUND", 404)
            captured = now()
            if digest is not None:
                previous = c.execute("""SELECT * FROM sessions WHERE agent_id=? AND conversation_digest=?
                                        ORDER BY rowid DESC LIMIT 1""", (data.agent_id, digest)).fetchone()
                if previous and previous["status"] == "frozen":
                    raise SocError("SESSION_FROZEN", 409)
                if previous and previous["status"] == "active":
                    if previous["expires_at"] > captured and data.reuse_active:
                        if previous["approved_task"] != data.approved_task:
                            raise SocError("SESSION_TASK_MISMATCH", 409)
                        return {key: previous[key] for key in (
                            "session_id", "task_id", "agent_id", "status", "budget_limit", "budget_used", "expires_at"
                        )} | {"reused": True}
                    c.execute("UPDATE sessions SET status='closed' WHERE session_id=?", (previous["session_id"],))
                    self.events.append(c, event_type="session.state_changed", source="registry", actor_type="operator",
                        actor_id=operator.operator_id, agent_id=data.agent_id, session_id=previous["session_id"],
                        task_id=previous["task_id"], reason_code="SESSION_ROTATED", details={"state": "closed"})
            session_id, task_id = new_id(), new_id()
            expires_at = captured + data.ttl_seconds
            c.execute("""INSERT INTO sessions(session_id,agent_id,task_id,approved_task,status,budget_limit,created_at,expires_at,conversation_digest)
                         VALUES(?,?,?,?,?,?,?,?,?)""",
                      (session_id, data.agent_id, task_id, data.approved_task, "active", data.budget_limit, captured, expires_at, digest))
            self.events.append(c, event_type="session.created", source="registry", actor_type="operator",
                               actor_id=operator.operator_id, agent_id=data.agent_id, session_id=session_id, task_id=task_id,
                               details={"budget_limit": data.budget_limit})
        result = {"session_id": session_id, "task_id": task_id, "agent_id": data.agent_id, "status": "active"}
        if digest is not None:
            result.update(reused=False, budget_limit=data.budget_limit, budget_used=0, expires_at=expires_at)
        return result

    def change_session(self, session_id, state, operator):
        with self.db.write() as c:
            require_capability(c, operator, "respond")
            row = c.execute("SELECT * FROM sessions WHERE session_id=?", (session_id,)).fetchone()
            if not row:
                raise SocError("SESSION_NOT_FOUND", 404)
            if row["status"] == "closed":
                raise SocError("SESSION_CLOSED", 409)
            if row["expires_at"] <= now():
                if not (state == "active" and row["status"] == "frozen" and row["conversation_digest"] is not None):
                    raise SocError("SESSION_CLOSED", 409)
                # Clear the conversation freeze without reactivating an expired lease.
                state = "closed"
            if row["status"] != state:
                reason = "SESSION_UNFROZEN" if row["status"] == "frozen" else "SESSION_FROZEN"
                c.execute("UPDATE sessions SET status=? WHERE session_id=?", (state, session_id))
                self.events.append(c, event_type="session.state_changed", source="response", actor_type="operator",
                    actor_id=operator.operator_id, agent_id=row["agent_id"], session_id=session_id, task_id=row["task_id"],
                    reason_code=reason, details={"previous_state": row["status"], "state": state})
        return {"session_id": session_id, "status": state}

    @staticmethod
    def _manifest(session):
        manifest = PolicyManifest.model_validate_json(session["manifest"])
        if not hmac.compare_digest(fingerprint(manifest.model_dump(mode="json")), session["digest"]):
            raise ValueError("Policy integrity check failed")
        return manifest

    @staticmethod
    def _rule(session, action):
        manifest = SecurityCore._manifest(session)
        return next((rule for rule in manifest.rules if rule.kind == action.kind and rule.name == action.name
                     and action.target in rule.targets and session["approved_task"] in rule.tasks), None)

    def _unbound_denial(self, c, action, reason, principal=None, session=None):
        fields = {"agent_id": principal.agent_id, "actor_id": principal.key_id} if principal else {}
        if session is not None:
            fields.update(session_id=session["session_id"], task_id=session["task_id"], policy_version=session["policy_version"])
        self.events.append(c, event_type="policy.decision", source="security_core",
                           actor_type="agent" if principal else "unauthenticated", request_id=action.request_id,
                           decision="DENY", reason_code=reason, **fields)
        return Authorization(PolicyDecision(request_id=action.request_id, decision="DENY", state="denied", reason_code=reason))

    def _response(self, c, row, *, replayed=False, reason=None):
        session = c.execute("SELECT budget_limit,budget_used FROM sessions WHERE session_id=?", (row["session_id"],)).fetchone()
        return PolicyDecision(decision_id=row["decision_id"], request_id=row["request_id"], decision=row["decision"],
            reason_code=reason or row["reason_code"], state=row["state"], policy_version=row["policy_version"],
            action_fingerprint=row["fingerprint"], approval_id=row["approval_id"], cost_units=row["cost_units"],
            budget_remaining=session["budget_limit"] - session["budget_used"], replayed=replayed)

    def _decision_event(self, c, row, principal):
        return self.events.append(c, event_type="policy.decision", source="security_core", actor_type="agent", actor_id=principal.key_id,
            agent_id=row["agent_id"], session_id=row["session_id"], task_id=row["task_id"], request_id=row["request_id"],
            decision_id=row["decision_id"], policy_version=row["policy_version"], decision=row["decision"], reason_code=row["reason_code"],
            details={"kind": row["kind"], "action": row["name"], "target": row["target"], "state": row["state"],
                     "approval_id": row["approval_id"], "cost_units": row["cost_units"]})

    def _create_decision(self, c, principal, session, action, digest, *, decision, reason, state, permitted=False):
        decision_id = new_id()
        c.execute("""INSERT INTO decisions(decision_id,agent_id,session_id,task_id,request_id,fingerprint,policy_version,
                  kind,name,target,review_json,decision,reason_code,state,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (decision_id, principal.agent_id, session["session_id"], session["task_id"], action.request_id, digest,
             session["policy_version"], action.kind, action.name, action.target if permitted else "unapproved",
             canonical_json(review_details(action) if permitted else {}), decision, reason, state, now(), now()))
        return c.execute("SELECT * FROM decisions WHERE decision_id=?", (decision_id,)).fetchone()

    def _deny(self, c, principal, session, action, digest, existing, reason, *, guard_categories=None):
        if existing is None:
            row = self._create_decision(c, principal, session, action, digest, decision="DENY", reason=reason, state="denied")
        else:
            if existing["state"] == "reserved":
                c.execute("UPDATE sessions SET budget_used=budget_used-? WHERE session_id=?", (existing["cost_units"], session["session_id"]))
            c.execute("UPDATE decisions SET decision='DENY',reason_code=?,state='denied',cost_units=0,updated_at=? WHERE decision_id=?",
                      (reason, now(), existing["decision_id"]))
            row = c.execute("SELECT * FROM decisions WHERE decision_id=?", (existing["decision_id"],)).fetchone()
        event_id = self._decision_event(c, row, principal)
        if guard_categories:
            self.events.append(c, event_type="data.guard_blocked", source="content_guard", actor_type="service",
                agent_id=row["agent_id"], session_id=row["session_id"], task_id=row["task_id"], request_id=row["request_id"],
                decision_id=row["decision_id"], policy_version=row["policy_version"], reason_code=reason,
                details={"direction":"input", "kind":row["kind"], "categories":guard_categories, "decision_event_id":event_id})
        if reason == "BUDGET_EXHAUSTED":
            apply_budget_containment(self, c, row, event_id)
        return Authorization(self._response(c, row))

    def authorize(self, principal: Principal, action: ActionRequest, *, claim=False) -> Authorization:
        """An ALLOW is returned only after the write context commits successfully."""
        with self.db.write() as c:
            principal_active = self._principal_active(c, principal)
            if inspect_for_core(self, [action.request_id, action.session_id, action.name, action.target]):
                self.events.append(c, event_type="request.rejected", source="content_guard", actor_type="agent" if principal_active else "unauthenticated",
                    actor_id=principal.key_id if principal_active else None, agent_id=principal.agent_id if principal_active else None, reason_code="SENSITIVE_METADATA_BLOCKED")
                return Authorization(PolicyDecision(request_id="redacted", decision="DENY", state="denied", reason_code="SENSITIVE_METADATA_BLOCKED"))
            if not principal_active:
                return self._unbound_denial(c, action, "AUTH_REQUIRED")
            session = self._session(c, principal.agent_id, action.session_id)
            if session is None:
                return self._unbound_denial(c, action, "SESSION_NOT_AVAILABLE", principal)
            try:
                action = normalize_action(action)
                digest = fingerprint({"agent": principal.agent_id, "session": session["session_id"], "task": session["task_id"],
                                      "kind": action.kind, "name": action.name, "target": action.target, "arguments": action.arguments})
            except (ValueError, ValidationError, TypeError, RecursionError):
                return self._unbound_denial(c, action, "INVALID_OR_UNSUPPORTED_ACTION", principal, session)
            existing = c.execute("SELECT * FROM decisions WHERE agent_id=? AND session_id=? AND request_id=?",
                                 (principal.agent_id, action.session_id, action.request_id)).fetchone()
            if existing is None and session["conversation_digest"] is not None and c.execute("""
                SELECT 1 FROM sessions s JOIN decisions d USING(session_id)
                WHERE s.agent_id=? AND s.conversation_digest=? AND d.agent_id=s.agent_id AND d.request_id=? LIMIT 1
                """, (principal.agent_id, session["conversation_digest"], action.request_id)).fetchone():
                return self._unbound_denial(c, action, "REQUEST_BOUND_TO_PREVIOUS_SESSION", principal, session)
            if existing and existing["fingerprint"] != digest:
                return self._unbound_denial(c, action, "REQUEST_CONFLICT", principal, session)
            if existing and existing["state"] in {"claimed", "succeeded", "failed", "unknown"}:
                if session["status"] != "active" or session["expires_at"] <= now():
                    return self._unbound_denial(c, action, "SESSION_NOT_ACTIVE", principal, session)
                if existing["policy_version"] != session["policy_version"]:
                    return self._unbound_denial(c, action, "POLICY_CHANGED", principal, session)
                try:
                    self._manifest(session)
                except (ValidationError, ValueError):
                    return self._unbound_denial(c, action, "INVALID_POLICY", principal, session)
                return Authorization(self._response(c, existing, replayed=True))
            if existing and existing["state"] == "denied":
                return Authorization(self._response(c, existing, replayed=True))
            if session["status"] != "active" or session["expires_at"] <= now():
                return self._deny(c, principal, session, action, digest, existing, "SESSION_NOT_ACTIVE")
            if existing and existing["policy_version"] != session["policy_version"]:
                return self._deny(c, principal, session, action, digest, existing, "POLICY_CHANGED")
            categories = inspect_for_core(self, action.arguments)
            if categories:
                return self._deny(c, principal, session, action, digest, existing, "SENSITIVE_CONTENT_BLOCKED", guard_categories=categories)
            try:
                rule = self._rule(session, action)
            except (ValidationError, ValueError):
                return self._deny(c, principal, session, action, digest, existing, "INVALID_POLICY")
            if rule is None:
                return self._deny(c, principal, session, action, digest, existing, "ACTION_NOT_PERMITTED")
            if action.kind == "llm" and action.target != "soc-fixture-sales" and not (
                    self.settings.enable_external_llm and action.target == self.settings.upstream_model):
                return self._deny(c, principal, session, action, digest, existing, "MODEL_NOT_CONFIGURED")
            if rule.require_approval and action.kind != "tool":
                # Only the strict, fully reviewable tool arguments can receive HITL in this MVP.
                return self._deny(c, principal, session, action, digest, existing, "APPROVAL_MODE_UNSUPPORTED")
            cost = action_cost(action, rule.cost_units)
            if existing is None:
                existing = self._create_decision(c, principal, session, action, digest, decision="REQUIRE_APPROVAL",
                                                 reason="APPROVAL_REQUIRED", state="pending", permitted=True)
            approval = None
            if rule.require_approval:
                approval = c.execute("""SELECT * FROM approvals WHERE decision_id=? AND fingerprint=? AND policy_version=?
                    AND consumed_at IS NULL AND expires_at>? ORDER BY created_at DESC LIMIT 1""",
                    (existing["decision_id"], digest, session["policy_version"], now())).fetchone()
                if not claim or approval is None:
                    # Repeated pending checks return the durable decision without duplicating events.
                    seen = c.execute("SELECT 1 FROM events WHERE decision_id=? AND event_type='policy.decision'", (existing["decision_id"],)).fetchone()
                    if not seen:
                        self._decision_event(c, existing, principal)
                    return Authorization(self._response(c, existing, replayed=bool(seen)))
            if existing["state"] == "reserved" and not claim:
                return Authorization(self._response(c, existing, replayed=True))
            if existing["state"] != "reserved":
                reserved = c.execute("""UPDATE sessions SET budget_used=budget_used+? WHERE session_id=? AND agent_id=?
                    AND status='active' AND expires_at>? AND budget_used+?<=budget_limit""",
                    (cost, session["session_id"], principal.agent_id, now(), cost)).rowcount
                if reserved != 1:
                    return self._deny(c, principal, session, action, digest, existing, "BUDGET_EXHAUSTED")
            approval_id = existing["approval_id"]
            if approval is not None:
                approval_id = approval["approval_id"]
                consumed = c.execute("UPDATE approvals SET consumed_at=? WHERE approval_id=? AND consumed_at IS NULL AND expires_at>?",
                                     (now(), approval_id, now())).rowcount
                if consumed != 1:
                    raise SocError("APPROVAL_NOT_AVAILABLE", 409)
                self.events.append(c, event_type="approval.consumed", source="security_core", actor_type="service",
                    agent_id=principal.agent_id, session_id=session["session_id"], task_id=session["task_id"],
                    request_id=action.request_id, decision_id=existing["decision_id"], policy_version=session["policy_version"],
                    details={"approval_id": approval_id})
            state = "claimed" if claim else "reserved"
            c.execute("""UPDATE decisions SET decision='ALLOW',reason_code='POLICY_ALLOWED',state=?,cost_units=?,approval_id=?,
                claimed_at=?,updated_at=? WHERE decision_id=?""",
                      (state, cost, approval_id, now() if claim else None, now(), existing["decision_id"]))
            row = c.execute("SELECT * FROM decisions WHERE decision_id=?", (existing["decision_id"],)).fetchone()
            self._decision_event(c, row, principal)
            return Authorization(self._response(c, row), dispatch=claim)

    def approve(self, decision_id: str, expected_fingerprint: str, operator):
        with self.db.write() as c:
            require_capability(c, operator, "respond")
            row = c.execute("SELECT * FROM decisions WHERE decision_id=?", (decision_id,)).fetchone()
            if not row or row["state"] != "pending" or row["decision"] != "REQUIRE_APPROVAL":
                raise SocError("APPROVAL_NOT_PENDING", 409)
            session = self._session(c, row["agent_id"], row["session_id"])
            if (not session or session["status"] != "active" or session["expires_at"] <= now()
                    or row["policy_version"] != session["policy_version"] or row["fingerprint"] != expected_fingerprint):
                raise SocError("APPROVAL_CONTEXT_CHANGED", 409)
            try:
                self._manifest(session)
            except (ValidationError, ValueError):
                raise SocError("INVALID_POLICY", 409) from None
            previous = c.execute("SELECT * FROM approvals WHERE decision_id=? AND consumed_at IS NULL AND expires_at>? ORDER BY created_at DESC LIMIT 1",
                                 (decision_id, now())).fetchone()
            if previous:
                return {"approval_id": previous["approval_id"], "decision_id": decision_id, "expires_at": previous["expires_at"], "replayed": True}
            approval_id, expires = new_id(), now() + self.settings.approval_ttl
            c.execute("INSERT INTO approvals(approval_id,decision_id,fingerprint,policy_version,approved_by,created_at,expires_at) VALUES(?,?,?,?,?,?,?)",
                      (approval_id, decision_id, row["fingerprint"], row["policy_version"], operator.operator_id, now(), expires))
            self.events.append(c, event_type="approval.granted", source="response", actor_type="operator", agent_id=row["agent_id"],
                actor_id=operator.operator_id, session_id=row["session_id"], task_id=row["task_id"], request_id=row["request_id"], decision_id=decision_id,
                policy_version=row["policy_version"], details={"approval_id": approval_id, "expires_at": expires})
        return {"approval_id": approval_id, "decision_id": decision_id, "expires_at": expires, "replayed": False}

    def reject(self, decision_id: str, expected_fingerprint: str, operator):
        with self.db.write() as c:
            require_capability(c, operator, "respond")
            row = c.execute("SELECT * FROM decisions WHERE decision_id=?", (decision_id,)).fetchone()
            if not row or row["state"] != "pending" or row["fingerprint"] != expected_fingerprint:
                raise SocError("APPROVAL_NOT_PENDING", 409)
            c.execute("UPDATE decisions SET decision='DENY',reason_code='OPERATOR_REJECTED',state='denied',updated_at=? WHERE decision_id=?",
                      (now(), decision_id))
            self.events.append(c, event_type="approval.rejected", source="response", actor_type="operator",
                actor_id=operator.operator_id, agent_id=row["agent_id"], session_id=row["session_id"], task_id=row["task_id"], request_id=row["request_id"],
                decision_id=decision_id, policy_version=row["policy_version"], decision="DENY", reason_code="OPERATOR_REJECTED")
        return {"decision_id":decision_id, "decision":"DENY", "reason_code":"OPERATOR_REJECTED"}

    def _claimed_row(self, c, principal, decision_id):
        row = c.execute("SELECT * FROM decisions WHERE decision_id=? AND agent_id=? AND state='claimed'", (decision_id, principal.agent_id)).fetchone()
        if row is None:
            raise SocError("EXECUTION_NOT_CLAIMED", 409)
        session = self._session(c, principal.agent_id, row["session_id"])
        active = (self._principal_active(c, principal) and session is not None and session["status"] == "active"
                  and session["expires_at"] > now() and session["policy_version"] == row["policy_version"])
        if active:
            try:
                self._manifest(session)
            except (ValidationError, ValueError):
                active = False
        if active and row["approval_id"]:
            approval = c.execute("""SELECT 1 FROM approvals WHERE approval_id=? AND decision_id=? AND fingerprint=?
                    AND policy_version=? AND consumed_at IS NOT NULL AND expires_at>?""",
                    (row["approval_id"], row["decision_id"], row["fingerprint"], row["policy_version"], now())).fetchone()
            active = bool(approval)
        return row, active

    def finish(self, c, row, outcome: ToolOutcome, *, safe_result=None, provenance=None):
        if outcome.decision_id != row["decision_id"] or outcome.request_id != row["request_id"] or row["state"] != "claimed":
            raise SocError("OUTCOME_CONTEXT_INVALID", 409)
        payload = outcome.model_dump(mode="json")
        c.execute("INSERT INTO outcomes VALUES(?,?,?,?,?,?)", (row["decision_id"], row["request_id"], outcome.status,
                  canonical_json(payload), canonical_json(safe_result) if safe_result is not None else None, now()))
        state = {"SUCCEEDED": "succeeded", "FAILED": "failed", "UNKNOWN": "unknown"}[outcome.status]
        c.execute("UPDATE decisions SET state=?,updated_at=? WHERE decision_id=? AND state='claimed'", (state, now(), row["decision_id"]))
        details = {key: value for key, value in payload.items() if key not in {"schema_version", "decision_id", "request_id"}}
        if provenance is not None:
            details["provenance"] = provenance
        self.events.append(c, event_type={"tool": "tool.outcome", "llm": "llm.outcome", "memory": "memory.outcome"}[row["kind"]],
            source="execution_gateway", actor_type="service", agent_id=row["agent_id"], session_id=row["session_id"],
            task_id=row["task_id"], request_id=row["request_id"], decision_id=row["decision_id"], policy_version=row["policy_version"],
            reason_code=outcome.reason_code, details=details)
        return payload

    def read_outcome(self, principal, decision_id):
        with self.db.read() as c:
            if not self._principal_active(c, principal):
                raise SocError("AUTH_REQUIRED", 401)
            row = c.execute("""SELECT o.* FROM outcomes o JOIN decisions d ON d.decision_id=o.decision_id
                    JOIN sessions s ON s.session_id=d.session_id
                    WHERE d.agent_id=? AND d.decision_id=? AND s.status='active' AND s.expires_at>?""",
                    (principal.agent_id, decision_id, now())).fetchone()
            if row:
                return json.loads(row["payload"]), json.loads(row["safe_result"]) if row["safe_result"] else None
        return None, None

    def tools(self, principal, session_id):
        with self.db.read() as c:
            session = self._session(c, principal.agent_id, session_id)
            if not self._principal_active(c, principal) or not session or session["status"] != "active" or session["expires_at"] <= now():
                return []
            try:
                manifest = self._manifest(session)
            except (ValueError, ValidationError):
                return []
            return [{**tool_definition(rule.name, mcp=True), "requires_approval": rule.require_approval}
                    for rule in manifest.rules if rule.kind == "tool" and rule.name in TOOL_MODELS and session["approved_task"] in rule.tasks]

    def observe(self, principal, data: RuntimeObservation):
        with self.db.write() as c:
            session = self._session(c, principal.agent_id, data.session_id)
            if not self._principal_active(c, principal) or not session or session["status"] != "active" or session["expires_at"] <= now():
                raise SocError("SESSION_NOT_AVAILABLE", 403)
            if inspect_for_core(self, data.observation_id):
                raise SocError("SENSITIVE_METADATA_BLOCKED", 422)
            event_id = self.events.append(c, event_type="runtime.observation", source="runtime_sdk", actor_type="agent",
                actor_id=principal.key_id, agent_id=principal.agent_id, session_id=session["session_id"], task_id=session["task_id"], policy_version=session["policy_version"],
                dedup_key=f"observation:{principal.agent_id}:{data.session_id}:{data.observation_id}",
                details={"category": data.category, "result": data.result, "byte_count": data.byte_count, "provenance": "agent_reported",
                         "content_origin":data.content_origin or "unknown", "content_trust":"agent_reported_untrusted"})
        return {"event_id": event_id, "provenance": "agent_reported"}
