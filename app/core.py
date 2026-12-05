import hmac
import json
from dataclasses import dataclass
from pydantic import ValidationError
from . import inventory
from .actions import (FIXTURE_MODEL, STORE_CATALOG_LOOKUP, TOOL_MODELS, action_cost, match_policy_rule,
                      is_mcp_tool, mcp_route, normalize_action, review_details, tool_definition, tool_destination)
from .config import Settings
from .credential_broker import CredentialBroker, CredentialReference
from .key_provider import KeyProvider
from .db import Database
from .dlp import action_for
from .dlp_policy import DLPPolicy, policy_from_session
from .errors import SocError
from .delegation import (DelegatedAuthority, MEMORY_SCOPES, TOOL_SCOPES, attach_delegation, delegation_record,
                         execution_authority, is_delegated, live_delegation, prepare_delegation, protected_resource,
                         revoke_delegation, scope_for_action)
from .events import EventCollector
from .guardrails import inspect_dlp, inspect_for_core
from .identity import authenticate_operator, require_capability, require_session_scope, credential_status
from .mcp_registry import configured_endpoint, pin_for_tool, quarantine_tool
from .memory_provenance import memory_lease_matches, memory_lease_token, requires_memory_lease
from .circuit_breakers import CircuitWindow, containment_reason, record_failure
from .response import apply_budget_containment, apply_circuit_containment, set_session_state
from .governance import inspect_manifest, shadowed_digest, verified_manifest
from .shadow import candidate_tracks_breakers, record_evaluation
from .provenance import (ALL_TAINT, SENSITIVE, Source, evidence, external_egress, labels, policy_restriction,
                         request_evidence, scope_key, session_mask, store_evidence, taint_context_changed, taint_relevance)
from .schemas import (ActionRequest, AgentCreate, AgentSecurityContext, PolicyDecision,
                      PolicyManifest, SessionCreate, ToolOutcome, RuntimeObservation)
from .security import (bearer, canonical_json, fingerprint, issue_key,
                       new_id, now, secret_digest, split_key)
from .sequence_policy import SequenceHistory, binding_matches
from .policy_validation import ToolRateWindow, rate_scope
from .risk_tiering import requires_review as tier_review_required
from .storage.statements import Statement


@dataclass(frozen=True)
class Principal:
    agent_id: str
    key_id: str


@dataclass(frozen=True)
class Authorization:
    decision: PolicyDecision
    dispatch: bool = False
    action: ActionRequest | None = None
    dlp_policy: DLPPolicy | None = None
    delegation: DelegatedAuthority | None = None


def session_status(row, captured):
    if row["status"] == "frozen" and row["conversation_digest"] is not None:
        return "frozen"
    return "closed" if row["expires_at"] <= captured else row["status"]


class SecurityCore:
    def __init__(self, settings: Settings, *, broker: CredentialBroker | None = None,
                 key_provider: KeyProvider | None = None):
        self.settings = settings
        self._memory_lease_key = hmac.digest(settings.admin_key.encode("utf-8"), b"soc-memory-lease-v1", "sha256")
        self.db = Database(settings.db_path, key_provider=key_provider, initial_key_id=settings.data_key_id)
        self.events = EventCollector(known_secrets=(settings.admin_key, settings.upstream_key))
        self.broker = broker if broker is not None else CredentialBroker(legacy_key=settings.upstream_key)
        self._credential_references = settings.credential_references()
        self.db.initialize()
        self._sync_credential_references()

    def _sync_credential_references(self):
        # Only trusted host configuration can provision or replace references.
        with self.db.write_store() as c:
            for scope in ("llm.inference", "llm.analyst", "catalogue.read"):
                reference = self._credential_references.get(scope)
                current = c.run(Statement.CREDENTIAL_REFERENCE, (scope,)).fetchone()
                if reference == (CredentialReference(**dict(current)) if current else None):
                    continue
                if reference is None:
                    c.run(Statement.DELETE_CREDENTIAL_REFERENCE, (scope,))
                else:
                    c.run(Statement.UPSERT_CREDENTIAL_REFERENCE,
                          (scope, reference.provider, reference.locator, reference.audience_digest))
                self.events.append(c, event_type="broker.reference_changed", source="credential_broker",
                    actor_type="service", details={"scope": scope, "configured": reference is not None})

    def credential_reference(self, c, scope):
        expected = self._credential_references.get(scope)
        if expected is None:
            return None
        row = c.run(Statement.CREDENTIAL_REFERENCE, (scope,)).fetchone()
        if row is not None and CredentialReference(**dict(row)) == expected:
            return expected
        return None

    def claim_active(self, principal, decision_id):
        # Used after an out-of-transaction provider read, before upstream dispatch.
        with self.db.read_store() as c:
            c.begin_snapshot()
            return self._claimed_row(c, principal, decision_id)[1]

    def audit_unauthenticated(self, reason: str, event_type: str = "auth.rejected"):
        with self.db.write_store() as c:
            self.events.append(c, event_type=event_type, source="security_core", actor_type="unauthenticated", reason_code=reason)

    def authenticate_admin(self, header: str | None):
        return authenticate_operator(self, header)

    def authenticate_agent(self, header: str | None) -> Principal:
        parts = split_key(bearer(header))
        reason, agent_id = "AUTH_REQUIRED", None
        signal = None
        if parts:
            key_id, secret = parts
            with self.db.read_store() as c:
                row = c.run(Statement.AGENT_CREDENTIAL_WITH_STATUS, (key_id,)).fetchone()
                if (row and hmac.compare_digest(row["secret_digest"], secret_digest(secret))
                        and row["revoked_at"] is None and row["expires_at"] > now() and row["status"] == "active"):
                    agent_id = row["agent_id"]
                    reason = self._inventory_identity(c, agent_id)
                    if reason is None:
                        return Principal(agent_id, key_id)
                    if reason in inventory.DRIFT_REASONS:
                        signal = reason
                elif row is None:
                    signal = "UNKNOWN_AGENT_CREDENTIAL"
        elif bearer(header).startswith("agk_"):
            signal = "UNKNOWN_AGENT_CREDENTIAL"
        with self.db.write_store() as c:
            if signal is not None and self.db.agent_inventory:
                inventory.record_signal(self, c, signal, "gateway_authentication", agent_id=agent_id)
            self.events.append(c, event_type="auth.rejected", source="security_core", actor_type="unauthenticated",
                               reason_code="AGENT_AUTH_REQUIRED" if reason == "AUTH_REQUIRED" else reason)
        raise SocError(reason, 401 if reason == "AUTH_REQUIRED" else 403)

    def _inventory_identity(self, c, agent_id):
        if self.db.agent_inventory:
            row = c.run(Statement.INVENTORY_IDENTITY, (agent_id,)).fetchone()
            return inventory.identity_denial(row)
        return "INVENTORY_STORE_REQUIRED" if self.settings.production else None

    def _session_inventory(self, c, session):
        if not self.db.agent_inventory:
            if self.settings.production:
                raise SocError("INVENTORY_STORE_REQUIRED", 503)
            return None, None
        context = inventory.context_for(c, session["agent_id"], now())
        try:
            manifest = self._manifest(session)
        except (ValidationError, TypeError, ValueError):
            raise SocError("INVALID_POLICY", 403) from None
        risk = context.assess(manifest, budget=session["budget_limit"],
                              delegated=is_delegated(session), sensitive=bool(session_mask(session) & SENSITIVE))
        denial = context.denial(risk, production=self.settings.production, budget=session["budget_limit"])
        if denial is not None:
            raise SocError(denial, 403)
        return context, risk

    @staticmethod
    def _principal_active(c, principal: Principal):
        return c.run(Statement.AGENT_CREDENTIAL_ACTIVE,
                         (principal.key_id, principal.agent_id, now())).fetchone() is not None

    @staticmethod
    def _session(c, agent_id, session_id):
        return c.run(Statement.SESSION_POLICY_CONTEXT, (session_id, agent_id)).fetchone()

    def _context(self, c, row):
        delegation = None
        delegated_active = None
        if is_delegated(row):
            try:
                current = live_delegation(self, c, row, now())
                delegation = current.record.grant
                delegated_active = session_status(row, now()) == "active"
            except SocError:
                delegated_active = False
        return AgentSecurityContext(agent_id=row["agent_id"], session_id=row["session_id"], task_id=row["task_id"],
                                    approved_task=row["approved_task"], policy_version=row["policy_version"],
                                    policy_digest=row["digest"], status=session_status(row, now()), budget_limit=row["budget_limit"],
                                    budget_used=row["budget_used"], integrations=json.loads(row["integrations"]),
                                    taint=labels(session_mask(row)), delegation=delegation,
                                    delegation_active=delegated_active)

    def _issue_credential(self, c, agent_id, ttl, operator):
        key_id, token, digest = issue_key()
        expiration = now() + ttl
        c.run(Statement.INSERT_AGENT_CREDENTIAL,
                  (key_id, agent_id, digest, now(), expiration))
        self.events.append(c, event_type="credential.issued", source="registry", actor_type="operator", actor_id=operator.operator_id, agent_id=agent_id,
                           details={"credential_id": key_id, "expires_at": expiration})
        return {"key_id": key_id, "agent_token": token, "expires_at": expiration}

    def register(self, data: AgentCreate, operator):
        agent_id = new_id()
        manifest = data.policy.model_dump(mode="json")
        if inspect_for_core(self, data.model_dump(mode="json")):
            raise SocError("SENSITIVE_METADATA_BLOCKED", 422)
        with self.db.write_store() as c:
            require_capability(c, operator, "manage")
            if self.settings.production and data.policy.rules:
                raise SocError("REVIEWED_POLICY_REQUIRED", 403)
            if (any(rule.parameter_policy is not None for rule in data.policy.rules)
                    and not inspect_manifest(self, data.policy)["supported"]):
                raise SocError("POLICY_CONTAINS_UNSUPPORTED_RULES", 422)
            c.run(Statement.INSERT_AGENT, (agent_id, data.name, data.framework,
                      canonical_json(sorted(set(data.integrations))), "active", 1, now()))
            c.run(Statement.INSERT_POLICY, (agent_id, 1, canonical_json(manifest), fingerprint(manifest), now()))
            inventory.enroll(self, c, agent_id, data.inventory, data.policy)
            self.events.append(c, event_type="agent.registered", source="registry", actor_type="operator", actor_id=operator.operator_id, agent_id=agent_id, policy_version=1)
            credential = self._issue_credential(c, agent_id, data.credential_ttl_seconds, operator)
        return {"agent_id": agent_id, "name": data.name, "policy_version": 1, **credential}

    def add_credential(self, agent_id: str, ttl: int, operator):
        with self.db.write_store() as c:
            require_capability(c, operator, "manage")
            if not c.run(Statement.ACTIVE_AGENT_EXISTS, (agent_id,)).fetchone():
                raise SocError("AGENT_NOT_FOUND", 404)
            return self._issue_credential(c, agent_id, ttl, operator)

    def revoke(self, key_id: str, operator):
        with self.db.write_store() as c:
            require_capability(c, operator, "manage")
            row = c.run(Statement.AGENT_CREDENTIAL_REVOCATION, (key_id,)).fetchone()
            if not row:
                raise SocError("CREDENTIAL_NOT_FOUND", 404)
            if row["revoked_at"] is None:
                c.run(Statement.REVOKE_AGENT_CREDENTIAL, (now(), key_id))
                self.events.append(c, event_type="credential.revoked", source="registry", actor_type="operator",
                                   actor_id=operator.operator_id, agent_id=row["agent_id"], details={"credential_id": key_id})
        return {"key_id": key_id, "revoked": True}

    def list_credentials(self, agent_id, operator):
        with self.db.read_store() as c:
            require_capability(c, operator, "manage")
            if not c.run(Statement.AGENT_EXISTS, (agent_id,)).fetchone():
                raise SocError("AGENT_NOT_FOUND", 404)
            rows = c.run(Statement.AGENT_CREDENTIALS, (agent_id,)).fetchall()
            return [credential_status(row) for row in rows]

    def rotate_credential(self, key_id, ttl, operator):
        with self.db.write_store() as c:
            require_capability(c, operator, "manage")
            row = c.run(Statement.AGENT_CREDENTIAL_WITH_STATUS, (key_id,)).fetchone()
            if not row or row["revoked_at"] is not None or row["status"] != "active":
                raise SocError("CREDENTIAL_NOT_AVAILABLE", 409)
            c.run(Statement.REVOKE_AGENT_CREDENTIAL, (now(), key_id))
            replacement = self._issue_credential(c, row["agent_id"], ttl, operator)
            self.events.append(c, event_type="credential.rotated", source="registry", actor_type="operator",
                actor_id=operator.operator_id, agent_id=row["agent_id"],
                details={"old_credential_id":key_id,"new_credential_id":replacement["key_id"]})
            return {**replacement, "agent_id":row["agent_id"], "revoked_key_id":key_id}

    def set_policy(self, agent_id, policy: PolicyManifest, operator):
        if self.settings.production:
            raise SocError("REVIEWED_POLICY_REQUIRED", 403)
        if (any(rule.parameter_policy is not None for rule in policy.rules)
                and not inspect_manifest(self, policy)["supported"]):
            raise SocError("POLICY_CONTAINS_UNSUPPORTED_RULES", 422)
        manifest = policy.model_dump(mode="json")
        if inspect_for_core(self, manifest):
            raise SocError("SENSITIVE_METADATA_BLOCKED", 422)
        with self.db.write_store() as c:
            require_capability(c, operator, "manage")
            row = c.run(Statement.AGENT_POLICY_VERSION, (agent_id,)).fetchone()
            if not row:
                raise SocError("AGENT_NOT_FOUND", 404)
            digest = fingerprint(manifest)
            if shadowed_digest(c, agent_id, digest):
                raise SocError("SHADOW_REVIEW_REQUIRED", 409)
            version = row["policy_version"] + 1
            c.run(Statement.INSERT_POLICY, (agent_id, version, canonical_json(manifest), digest, now()))
            risk = inventory.link_policy(self, c, agent_id, row["policy_version"], version, policy, reviewed=False)
            c.run(Statement.SET_POLICY_VERSION, (version, agent_id))
            c.run(Statement.STOP_SHADOW_FOR_AGENT, (now(), agent_id))
            self.events.append(c, event_type="policy.updated", source="registry", actor_type="operator", actor_id=operator.operator_id,
                               agent_id=agent_id, policy_version=version, reason_code="OWNER_DIRECT_UPDATE",
                               details={"deployment_mode": self.settings.deployment_mode,
                                        **({"risk": risk.evidence()} if risk is not None else {})})
        return {"agent_id": agent_id, "policy_version": version}

    def create_session(self, data: SessionCreate, operator):
        if inspect_for_core(self, data.model_dump(mode="json")):
            raise SocError("SENSITIVE_METADATA_BLOCKED", 422)
        if (data.delegation is not None and inspect_for_core(self, [
                data.agent_id, data.approved_task, data.external_conversation_id, data.delegation.parent_session_id],
                extra_secrets=(data.delegation.end_user_id,))):
            raise SocError("SENSITIVE_METADATA_BLOCKED", 422)
        conversation = data.external_conversation_id
        digest = fingerprint({"agent_id": data.agent_id, "external_conversation_id": conversation}) if conversation is not None else None
        with self.db.write_store() as c:
            require_capability(c, operator, "issue_sessions")
            require_session_scope(c, operator, data.agent_id)
            agent = c.run(Statement.AGENT_STATUS, (data.agent_id,)).fetchone()
            if not agent or agent["status"] != "active":
                raise SocError("AGENT_NOT_FOUND", 404)
            captured = now()
            previous = c.run(Statement.LATEST_CONVERSATION_SESSION, (data.agent_id, digest)).fetchone() if digest is not None else None
            if previous and previous["status"] == "frozen":
                raise SocError("SESSION_FROZEN", 409)
            grant, root_id, reusable = prepare_delegation(self, c, data, operator, previous, captured)
            if self.db.agent_inventory:
                context = inventory.context_for(c, data.agent_id, captured)
                policy = c.run(Statement.EFFECTIVE_POLICY, (data.agent_id,)).fetchone()
                try:
                    manifest = verified_manifest(policy["manifest"], policy["digest"])
                except (ValidationError, TypeError, ValueError):
                    raise SocError("AGENT_PROFILE_DRIFT", 403) from None
                lease_budget = data.budget_limit
                if previous and previous["status"] == "active" and previous["expires_at"] > captured and data.reuse_active and reusable:
                    lease_budget = previous["budget_limit"]
                risk = context.assess(manifest, budget=lease_budget, delegated=grant is not None)
                denial = context.denial(risk, production=self.settings.production, budget=lease_budget)
                if denial is not None:
                    raise SocError(denial, 403)
                c.run(Statement.INVENTORY_OBSERVE_LEASE, (data.agent_id, lease_budget, int(grant is not None)))
            elif self.settings.production:
                raise SocError("INVENTORY_STORE_REQUIRED", 503)
            has_memory_scope = grant is not None and any(scope in MEMORY_SCOPES.values() for scope in grant.scopes)
            bind_memory = (self.settings.production or data.bind_memory or has_memory_scope
                           or (previous is not None and requires_memory_lease(previous)))
            if bind_memory and not self.db.memory_lifecycle:
                raise SocError("MEMORY_MIGRATION_REQUIRED", 503)
            if previous and previous["status"] == "active":
                if previous["expires_at"] > captured and data.reuse_active and reusable:
                    if previous["approved_task"] != data.approved_task:
                        raise SocError("SESSION_TASK_MISMATCH", 409)
                    result = {key: previous[key] for key in (
                        "session_id", "task_id", "agent_id", "status", "budget_limit", "budget_used", "expires_at"
                    )} | {"reused": True} | ({"delegated": True} if grant is not None else {})
                    if bind_memory:
                        if previous["bind_memory"] == 0:
                            c.run(Statement.BIND_SESSION_MEMORY, (previous["session_id"],))
                            self.events.append(c, event_type="memory.lease_bound", source="registry", actor_type="operator",
                                actor_id=operator.operator_id, agent_id=data.agent_id, session_id=previous["session_id"],
                                task_id=previous["task_id"])
                        result["memory_lease_token"] = memory_lease_token(self._memory_lease_key, data.agent_id, previous["session_id"])
                    return result
                c.run(Statement.CLOSE_SESSION, (previous["session_id"],))
                self.events.append(c, event_type="session.state_changed", source="registry", actor_type="operator",
                    actor_id=operator.operator_id, agent_id=data.agent_id, session_id=previous["session_id"],
                    task_id=previous["task_id"], reason_code="SESSION_ROTATED", details={"state": "closed"})
            session_id, task_id = new_id(), new_id()
            expires_at = captured + data.ttl_seconds
            c.run(Statement.INSERT_SESSION,
                      (session_id, data.agent_id, task_id, data.approved_task, "active", data.budget_limit, captured, expires_at, digest))
            c.run(Statement.ENSURE_TAINT_SCOPE, (data.agent_id, *scope_key(session_id, digest)))
            if grant is not None:
                attach_delegation(c, session_id, grant, root_id)
            lease_token = None
            if bind_memory:
                c.run(Statement.BIND_SESSION_MEMORY, (session_id,))
                lease_token = memory_lease_token(self._memory_lease_key, data.agent_id, session_id)
            self.events.append(c, event_type="session.created", source="registry", actor_type="operator",
                               actor_id=operator.operator_id, agent_id=data.agent_id, session_id=session_id, task_id=task_id,
                               details={"budget_limit": data.budget_limit, **({"delegated": True} if grant is not None else {}),
                                        **({"memory_bound": True} if lease_token is not None else {})})
        result = {"session_id": session_id, "task_id": task_id, "agent_id": data.agent_id, "status": "active"}
        if digest is not None:
            result.update(reused=False, budget_limit=data.budget_limit, budget_used=0, expires_at=expires_at)
        if grant is not None:
            result.update(delegated=True, delegation_expires_at=grant.expires_at)
        if lease_token is not None:
            result["memory_lease_token"] = lease_token
        return result

    def revoke_session_delegation(self, session_id, operator):
        with self.db.write_store() as c:
            require_capability(c, operator, "respond")
            session = c.run(Statement.SESSION_BY_ID, (session_id,)).fetchone()
            if not is_delegated(session):
                raise SocError("DELEGATION_NOT_FOUND", 404)
            if revoke_delegation(c, session, now()):
                self.events.append(c, event_type="session.delegation_revoked", source="registry",
                    actor_type="operator", actor_id=operator.operator_id, agent_id=session["agent_id"],
                    session_id=session_id, task_id=session["task_id"], reason_code="DELEGATION_REVOKED")
        return {"session_id": session_id, "revoked": True}

    def change_session(self, session_id, state, operator, justification=None):
        return set_session_state(self, session_id, state, operator, justification)

    @staticmethod
    def _manifest(session):
        return verified_manifest(session["manifest"], session["digest"])

    @staticmethod
    def _rule(session, action):
        manifest = SecurityCore._manifest(session)
        return match_policy_rule(manifest, session["approved_task"], kind=action.kind, name=action.name, target=action.target)

    def _unbound_denial(self, c, action, reason, principal=None, session=None, *, mcp_pin=None):
        fields = {"agent_id": principal.agent_id, "actor_id": principal.key_id} if principal else {}
        if session is not None:
            fields.update(session_id=session["session_id"], task_id=session["task_id"], policy_version=session["policy_version"])
        stamp = mcp_pin.stamp() if mcp_pin is not None else None
        if action.kind == "tool" and is_mcp_tool(action.name):
            fields["details"] = {"kind": "tool", "action": action.name, "mcp": stamp}
        if is_delegated(session):
            fields.setdefault("details", {})["delegated"] = True
        self.events.append(c, event_type="policy.decision", source="security_core",
                           actor_type="agent" if principal else "unauthenticated", request_id=action.request_id,
                           decision="DENY", reason_code=reason, **fields)
        return Authorization(PolicyDecision(request_id=action.request_id, decision="DENY", state="denied", reason_code=reason,
                                            policy_version=session["policy_version"] if session is not None else None,
                                            mcp=stamp))

    def _response(self, c, row, *, replayed=False, reason=None, mcp_pin=None):
        session = c.run(Statement.SESSION_BUDGET, (row["session_id"],)).fetchone()
        return PolicyDecision(decision_id=row["decision_id"], request_id=row["request_id"], decision=row["decision"],
            reason_code=reason or row["reason_code"], state=row["state"], policy_version=row["policy_version"],
            action_fingerprint=row["fingerprint"], approval_id=row["approval_id"], cost_units=row["cost_units"],
            budget_remaining=session["budget_limit"] - session["budget_used"], replayed=replayed,
            mcp=mcp_pin.stamp() if mcp_pin is not None else None)

    def _decision_event(self, c, row, principal, session, *, shadow_action=None, history=None, intake=None,
                        prior_rate=None, mcp_pin=None, delegation=None, breaker_window=None,
                        breaker_rules=(), breaker_trip=None, inventory_context=None, risk=None):
        shadow_tracks = False
        if shadow_action is not None:
            # A candidate-only rule can load history here. It sees the same
            # pre-decision steps as the effective rule even for this first claim.
            shadow_tracks = record_evaluation(self, c, session, shadow_action, row, history=history,
                                              prior_rate=prior_rate, delegation=delegation,
                                              breaker_window=breaker_window, inventory_context=inventory_context,
                                              effective_risk=risk)
        event_id = self.events.append(c, event_type="policy.decision", source="security_core", actor_type="agent", actor_id=principal.key_id,
            agent_id=row["agent_id"], session_id=row["session_id"], task_id=row["task_id"], request_id=row["request_id"],
            decision_id=row["decision_id"], policy_version=row["policy_version"], decision=row["decision"], reason_code=row["reason_code"],
            sequence_session=session, sequence_steps=self.events.decision_steps(row),
            details={"kind": row["kind"], "action": row["name"], "target": row["target"], "state": row["state"],
                     "approval_id": row["approval_id"], "cost_units": row["cost_units"],
                     **({"delegated": True} if is_delegated(session) else {}),
                     **({"mcp": mcp_pin.stamp()} if mcp_pin is not None else {}),
                     **({"risk": risk.evidence()} if risk is not None else {}),
                     **self.events.provenance_details(row["taint_mask"], intake)})
        if intake is not None:
            store_evidence(c, session, intake, event_id)
        if breaker_window is not None and row["decision"] in {"ALLOW", "DENY"}:
            if breaker_trip is None and breaker_rules and row["decision"] == "DENY":
                breaker_trip = breaker_window.evaluate(breaker_rules, decision_id=row["decision_id"], denied=True)
            if breaker_rules or shadow_tracks or (
                    shadow_action is None and candidate_tracks_breakers(c, session)):
                breaker_window.record(row)
            if breaker_trip is not None:
                apply_circuit_containment(self, c, row, session, breaker_window, breaker_trip, event_id)
        return event_id

    def _create_decision(self, c, principal, session, action, digest, *, decision, reason, state,
                         permitted=False, intake=None, relevance=ALL_TAINT, sequence_binding=None, mcp_pin=None,
                         authority=None):
        decision_id = new_id()
        taint = session_mask(session)
        c.run(Statement.INSERT_DECISION,
            (decision_id, principal.agent_id, session["session_id"], session["task_id"], action.request_id, digest,
             session["policy_version"], action.kind, action.name, action.target if permitted else "unapproved",
             canonical_json(review_details(action) if permitted else {}), decision, reason, state, now(), now(),
             session["dlp_version"], intake.context_mask(taint) if intake is not None else taint, relevance, sequence_binding))
        if authority is not None:
            if c.run(Statement.BIND_DELEGATED_DECISION, (decision_id, authority.binding)).rowcount != 1:
                raise SocError("DELEGATION_CONTEXT_CHANGED", 503)
        if mcp_pin is not None:
            c.run(Statement.MCP_BIND_DECISION, (decision_id, mcp_pin.alias, mcp_pin.version, mcp_pin.digest))
        return c.run(Statement.DECISION_BY_ID, (decision_id,)).fetchone()

    def record_dlp(self, c, row, inspection, operation, *, direction, reason, decision_event_id=None):
        event_type = {"mask": "data.guard_redacted", "require_approval": "data.guard_review", "block": "data.guard_blocked"}[operation]
        release_status = "redacted" if operation == "mask" else "withheld"
        if operation == "require_approval" and direction == "input":
            release_status = "pending"
        self.events.append(c, event_type=event_type,
            source="content_guard", actor_type="service", agent_id=row["agent_id"],
            session_id=row["session_id"], task_id=row["task_id"], request_id=row["request_id"],
            decision_id=row["decision_id"], policy_version=row["policy_version"], reason_code=reason,
            details={"direction": direction, "kind": row["kind"], "categories": inspection.categories,
                     "counts": inspection.counts, "action": operation, "dlp_policy_version": row["dlp_version"],
                     "release_status": release_status,
                     **({"decision_event_id": decision_event_id} if decision_event_id else {})})

    def _deny(self, c, principal, session, action, digest, existing, reason, *, inspection=None, shadow_action=None,
              history=None, intake=None, mcp_pin=None, delegation=None, breaker_window=None,
              breaker_rules=(), breaker_trip=None, inventory_context=None, risk=None):
        if existing is None:
            row = self._create_decision(c, principal, session, action, digest, decision="DENY", reason=reason,
                                        state="denied", intake=intake, mcp_pin=mcp_pin)
        else:
            if existing["state"] == "reserved":
                c.run(Statement.REFUND_SESSION_BUDGET, (existing["cost_units"], session["session_id"]))
            c.run(Statement.DENY_UNCLAIMED_DECISION,
                      (reason, now(), existing["decision_id"]))
            row = c.run(Statement.DECISION_BY_ID, (existing["decision_id"],)).fetchone()
        event_id = self._decision_event(c, row, principal, session, shadow_action=shadow_action, history=history,
                                        intake=intake, mcp_pin=mcp_pin, delegation=delegation,
                                        breaker_window=breaker_window, breaker_rules=breaker_rules, breaker_trip=breaker_trip,
                                        inventory_context=inventory_context, risk=risk)
        if inspection is not None:
            self.record_dlp(c, row, inspection, "block", direction="input", reason=reason, decision_event_id=event_id)
        if reason == "BUDGET_EXHAUSTED":
            apply_budget_containment(self, c, row, event_id)
        return Authorization(self._response(c, row, mcp_pin=mcp_pin))

    def _mcp_gate(self, c, session, action, observation):
        try:
            pin = pin_for_tool(c, action.name)
        except SocError:
            return None, "INVALID_MCP_PIN"
        if pin is None:
            return None, "MCP_TOOL_NOT_REGISTERED"
        if pin.status != "active":
            return pin, "MCP_TOOL_QUARANTINED"
        if configured_endpoint(self.settings, pin) is None:
            return pin, "MCP_SERVER_NOT_ALLOWED"
        if observation is None:
            return pin, "MCP_LIVE_VERIFICATION_REQUIRED"
        if not observation.matches(pin):
            return pin, "MCP_PIN_CHANGED"
        if observation.quarantine:
            quarantine_tool(self, c, pin, observation, session)
            return pin, observation.reason or "MCP_TOOL_QUARANTINED"
        if observation.reason is not None:
            return pin, observation.reason
        if observation.observed_digest is None or not hmac.compare_digest(observation.observed_digest, pin.digest):
            return pin, "MCP_LIVE_VERIFICATION_REQUIRED"
        return pin, None

    def authorize(self, principal: Principal, action: ActionRequest, *, claim=False,
                  mcp_observation=None, memory_lease=None) -> Authorization:
        """An ALLOW is returned only after the write context commits successfully."""
        with self.db.write_store() as c:
            principal_active = self._principal_active(c, principal)
            if inspect_for_core(self, [action.request_id, action.session_id, action.name, action.target]):
                self.events.append(c, event_type="request.rejected", source="content_guard", actor_type="agent" if principal_active else "unauthenticated",
                    actor_id=principal.key_id if principal_active else None, agent_id=principal.agent_id if principal_active else None, reason_code="SENSITIVE_METADATA_BLOCKED")
                return Authorization(PolicyDecision(request_id="redacted", decision="DENY", state="denied", reason_code="SENSITIVE_METADATA_BLOCKED"))
            if not principal_active:
                return self._unbound_denial(c, action, "AUTH_REQUIRED")
            session = self._session(c, principal.agent_id, action.session_id)
            if session is None:
                reason = self._inventory_identity(c, principal.agent_id)
                if reason in inventory.DRIFT_REASONS:
                    inventory.record_signal(self, c, reason, "gateway_claim", agent_id=principal.agent_id)
                return self._unbound_denial(c, action, "SESSION_NOT_AVAILABLE", principal)
            live = None
            private = ()
            record = None
            if is_delegated(session):
                try:
                    record = delegation_record(c, session)
                    private = (record.grant.end_user_id,)
                    if inspect_for_core(self, [action.request_id, action.session_id, action.name, action.target],
                                        extra_secrets=private):
                        self.events.append(c, event_type="request.rejected", source="content_guard", actor_type="agent",
                                           actor_id=principal.key_id, agent_id=principal.agent_id,
                                           reason_code="SENSITIVE_METADATA_BLOCKED")
                        return Authorization(PolicyDecision(request_id="redacted", decision="DENY", state="denied",
                                                            reason_code="SENSITIVE_METADATA_BLOCKED"))
                except SocError as exc:
                    return self._unbound_denial(c, action, exc.code, principal, session)
            if action.kind == "memory" and not memory_lease_matches(
                    self._memory_lease_key, session, memory_lease, require=self.settings.production):
                return self._unbound_denial(c, action, "MEMORY_LEASE_REQUIRED", principal, session)
            try:
                inventory_context, risk = self._session_inventory(c, session)
            except SocError as exc:
                if exc.code in inventory.DRIFT_REASONS or exc.code == "INVALID_POLICY":
                    inventory.record_signal(self, c, "AGENT_PROFILE_DRIFT" if exc.code == "INVALID_POLICY" else exc.code,
                                            "gateway_claim", agent_id=principal.agent_id)
                return self._unbound_denial(c, action, exc.code, principal, session)
            if self.db.circuit_breakers:
                contained = containment_reason(c, session, action.kind, action.name, now())
                if contained is not None:
                    return self._unbound_denial(c, action, contained, principal, session)
            if record is not None:
                try:
                    live = live_delegation(self, c, session, now(), record=record)
                    if scope_for_action(action.kind, action.name) is None:
                        raise SocError("DELEGATED_ACTION_UNSUPPORTED", 403)
                except SocError as exc:
                    return self._unbound_denial(c, action, exc.code, principal, session)
            mcp_pin = None
            if action.kind == "tool" and is_mcp_tool(action.name):
                mcp_pin, denial = self._mcp_gate(c, session, action, mcp_observation)
                if denial is not None:
                    return self._unbound_denial(c, action, denial, principal, session, mcp_pin=mcp_pin)
            taint = session_mask(session)
            validator = mcp_pin.validator if mcp_pin is not None else None
            try:
                action = normalize_action(action, mcp_validator=validator)
            except (ValueError, ValidationError, TypeError, RecursionError):
                return self._unbound_denial(c, action, "INVALID_OR_UNSUPPORTED_ACTION", principal, session, mcp_pin=mcp_pin)
            dlp_policy = policy_from_session(session)
            inspection = inspect_dlp(self, action.arguments, extra_secrets=private)
            dlp_operation = action_for(inspection, dlp_policy.actions)
            safe_arguments = inspection.value
            if dlp_operation in {"mask", "require_approval"}:
                try:
                    action = normalize_action(action.model_copy(update={"arguments": safe_arguments}), mcp_validator=validator)
                    safe_arguments = action.arguments
                except (ValueError, ValidationError, TypeError, RecursionError):
                    dlp_operation = "block"
            existing = c.run(Statement.SESSION_REQUEST_DECISION,
                                 (principal.agent_id, action.session_id, action.request_id)).fetchone()
            if mcp_pin is not None and existing and not c.run(
                Statement.MCP_ACTIVE_DECISION_PIN, (existing["decision_id"],)
            ).fetchone():
                return self._unbound_denial(c, action, "MCP_PIN_INVALIDATED", principal, session, mcp_pin=mcp_pin)
            active_lease = session["status"] == "active" and session["expires_at"] > now()
            if inventory_context is not None and active_lease and inspection.counts and not inventory_context.row["observed_sensitive"]:
                c.run(Statement.INVENTORY_OBSERVE_SENSITIVE, (principal.agent_id,))
                inventory_context = inventory.context_for(c, principal.agent_id, now())
                risk = inventory_context.assess(self._manifest(session), budget=session["budget_limit"],
                                                delegated=is_delegated(session), sensitive=True)
                denial = inventory_context.denial(risk, production=self.settings.production, budget=session["budget_limit"])
                if denial is not None:
                    return self._unbound_denial(c, action, denial, principal, session, mcp_pin=mcp_pin)
            tier_review = risk is not None and tier_review_required(risk, production=self.settings.production,
                kind=action.kind, name=action.name, target=action.target)
            intake = request_evidence(action, sensitive=bool(inspection.counts)) if existing is None and active_lease else None
            effective_taint = intake.context_mask(taint) if intake is not None else taint
            rule = authority = delegation_denial = None
            if live is not None or protected_resource(self, action.kind, action.name, action.target):
                try:
                    rule = self._rule(session, action)
                    authority = execution_authority(self, session, action, rule, live)
                except SocError as exc:
                    delegation_denial = exc.code
                except (ValidationError, ValueError):
                    delegation_denial = "INVALID_POLICY"
            # Terminal retries compare their original binding. Pending and reserved
            # decisions must also match the live taint below. A clean snapshot keeps
            # its Phase 2.1 digest so migrated decisions still replay.
            bound_taint = existing["taint_mask"] if existing is not None else effective_taint
            digest = fingerprint({"agent": principal.agent_id, "session": session["session_id"], "task": session["task_id"],
                                  "kind": action.kind, "name": action.name, "target": action.target,
                                  "arguments": safe_arguments, "dlp_version": dlp_policy.version, "dlp_counts": inspection.counts,
                                  **({"taint_mask": bound_taint} if bound_taint else {}),
                                  **({"mcp": mcp_pin.stamp()} if mcp_pin is not None else {}),
                                  **({"delegation": authority.binding} if authority is not None else {})})
            if existing is None and session["conversation_digest"] is not None and c.run(Statement.CONVERSATION_REQUEST_EXISTS, (principal.agent_id, session["conversation_digest"], action.request_id)).fetchone():
                return self._unbound_denial(c, action, "REQUEST_BOUND_TO_PREVIOUS_SESSION", principal, session, mcp_pin=mcp_pin)
            if delegation_denial is not None:
                if existing is not None:
                    return self._unbound_denial(c, action, delegation_denial, principal, session)
                return self._deny(c, principal, session, action, digest, existing, delegation_denial, intake=intake,
                                  shadow_action=action if existing is None else None, delegation=live)
            if authority is not None and existing and existing["state"] != "denied":
                stamp = existing["delegation_binding"]
                if not isinstance(stamp, str) or not hmac.compare_digest(stamp, authority.binding):
                    return self._unbound_denial(c, action, "DELEGATION_CONTEXT_CHANGED", principal, session)
            if existing and existing["dlp_version"] != dlp_policy.version:
                if existing["state"] in {"pending", "reserved"}:
                    return self._deny(c, principal, session, action, digest, existing, "DLP_POLICY_CHANGED", mcp_pin=mcp_pin)
                return self._unbound_denial(c, action, "DLP_POLICY_CHANGED", principal, session, mcp_pin=mcp_pin)
            if existing and not hmac.compare_digest(existing["fingerprint"], digest):
                return self._unbound_denial(c, action, "REQUEST_CONFLICT", principal, session, mcp_pin=mcp_pin)
            if existing and existing["state"] in {"claimed", "succeeded", "failed", "unknown"}:
                if not active_lease:
                    return self._unbound_denial(c, action, "SESSION_NOT_ACTIVE", principal, session, mcp_pin=mcp_pin)
                if existing["policy_version"] != session["policy_version"]:
                    return self._unbound_denial(c, action, "POLICY_CHANGED", principal, session, mcp_pin=mcp_pin)
                if tier_review and not existing["approval_id"]:
                    return self._unbound_denial(c, action, "RISK_CONTEXT_CHANGED", principal, session, mcp_pin=mcp_pin)
                try:
                    self._manifest(session)
                except (ValidationError, ValueError):
                    return self._unbound_denial(c, action, "INVALID_POLICY", principal, session, mcp_pin=mcp_pin)
                return Authorization(self._response(c, existing, replayed=True, mcp_pin=mcp_pin),
                                     dlp_policy=dlp_policy, delegation=authority)
            if existing and existing["state"] == "denied":
                return Authorization(self._response(c, existing, replayed=True, mcp_pin=mcp_pin))
            if not active_lease:
                return self._deny(c, principal, session, action, digest, existing, "SESSION_NOT_ACTIVE", mcp_pin=mcp_pin)
            if existing and existing["policy_version"] != session["policy_version"]:
                return self._deny(c, principal, session, action, digest, existing, "POLICY_CHANGED", mcp_pin=mcp_pin)
            if existing and taint_context_changed(existing, taint):
                return self._deny(c, principal, session, action, digest, existing, "TAINT_CONTEXT_CHANGED", mcp_pin=mcp_pin)
            if dlp_operation == "block":
                return self._deny(c, principal, session, action, digest, existing, "SENSITIVE_CONTENT_BLOCKED",
                                  inspection=inspection, intake=intake, mcp_pin=mcp_pin)
            try:
                manifest = self._manifest(session)
                if live is None:
                    rule = match_policy_rule(manifest, session["approved_task"], kind=action.kind,
                                             name=action.name, target=action.target)
            except (ValidationError, ValueError):
                return self._deny(c, principal, session, action, digest, existing, "INVALID_POLICY", intake=intake, mcp_pin=mcp_pin)
            breaker_rules = manifest.circuit_breakers
            if breaker_rules and not self.db.circuit_breakers:
                raise SocError("CIRCUIT_STORE_REQUIRED", 503)
            breaker_window = CircuitWindow(c, session, action, safe_arguments) if self.db.circuit_breakers else None
            history = SequenceHistory(c, session)
            decision_evidence = {"shadow_action": action if existing is None else None, "history": history, "intake": intake,
                                 "mcp_pin": mcp_pin, "delegation": live,
                                 "breaker_window": breaker_window, "breaker_rules": breaker_rules,
                                 "inventory_context": inventory_context, "risk": risk}
            if rule is None:
                return self._deny(c, principal, session, action, digest, existing, "ACTION_NOT_PERMITTED", **decision_evidence)
            if live is None and rule.delegated_scopes:
                return self._deny(c, principal, session, action, digest, existing, "DELEGATION_REQUIRED", **decision_evidence)
            if action.kind == "llm" and action.target != FIXTURE_MODEL and not (
                    self.settings.enable_external_llm and action.target == self.settings.upstream_model):
                return self._deny(c, principal, session, action, digest, existing, "MODEL_NOT_CONFIGURED", **decision_evidence)
            if action.kind == "tool" and action.name == STORE_CATALOG_LOOKUP and not self.settings.catalogue_url:
                return self._deny(c, principal, session, action, digest, existing, "CATALOGUE_NOT_CONFIGURED", **decision_evidence)
            if rule.require_approval and action.kind != "tool":
                # Standalone unconditional approvals remain limited to reviewable tool rules.
                return self._deny(c, principal, session, action, digest, existing, "APPROVAL_MODE_UNSUPPORTED", **decision_evidence)
            outbound = external_egress(action.kind, action.name, action.target)
            restriction = policy_restriction(rule, effective_taint, outbound=outbound)
            if restriction is not None and restriction.decision == "DENY":
                return self._deny(c, principal, session, action, digest, existing, restriction.reason, **decision_evidence)
            sequence = history.evaluate(rule.sequence_policy)
            if sequence is not None and sequence.decision == "DENY":
                return self._deny(c, principal, session, action, digest, existing, sequence.reason, **decision_evidence)
            sequence_binding = sequence.binding if sequence is not None else None
            if existing is not None and not binding_matches(existing["sequence_binding"], sequence_binding):
                return self._deny(c, principal, session, action, digest, existing, "SEQUENCE_CONTEXT_CHANGED", **decision_evidence)
            parameters = rule.parameter_policy
            captured = now()
            limit = parameters.rate_limit if parameters is not None else None
            if parameters is not None:
                destination = tool_destination(self.settings, action.name)
                denial = parameters.denial(action.arguments, destination)
                if denial:
                    return self._deny(c, principal, session, action, digest, existing, denial, **decision_evidence)
            if limit is not None:
                window = ToolRateWindow(c, session, action.name, captured=captured)
                rate_count = window.count(limit)
                if rate_count >= limit.max_calls:
                    return self._deny(c, principal, session, action, digest, existing, "TOOL_RATE_LIMITED", **decision_evidence)
            cost = action_cost(action, rule.cost_units)
            first_decision = existing is None
            if tier_review and existing is not None and existing["state"] == "reserved" and not existing["approval_id"]:
                return self._deny(c, principal, session, action, digest, existing, "RISK_CONTEXT_CHANGED", **decision_evidence)
            approval_required = (tier_review or sequence is not None or restriction is not None or rule.require_approval
                                 or (authority is not None and authority.requires_approval)
                                 or dlp_operation == "require_approval"
                                 or (existing is not None and existing["reason_code"] == "RISK_TIER_APPROVAL_REQUIRED"))
            pending_reason = "DLP_APPROVAL_REQUIRED" if dlp_operation == "require_approval" else "APPROVAL_REQUIRED"
            if tier_review and pending_reason == "APPROVAL_REQUIRED":
                pending_reason = "RISK_TIER_APPROVAL_REQUIRED"
            if restriction is not None:
                pending_reason = restriction.reason
            if sequence is not None:
                pending_reason = sequence.reason
            if existing is None:
                existing = self._create_decision(c, principal, session, action, digest, decision="REQUIRE_APPROVAL",
                    reason=pending_reason, state="pending", permitted=True, intake=intake,
                    relevance=taint_relevance(rule, outbound=outbound), sequence_binding=sequence_binding,
                    mcp_pin=mcp_pin, authority=authority)
            approval = None
            if approval_required:
                approval = c.run(Statement.AVAILABLE_BOUND_APPROVAL,
                    (existing["decision_id"], digest, session["policy_version"], now())).fetchone()
                if not claim or approval is None:
                    # Repeated pending checks return the durable decision without duplicating events.
                    seen = c.run(Statement.DECISION_EVENT_EXISTS, (existing["decision_id"],)).fetchone()
                    if not seen:
                        event_id = self._decision_event(c, existing, principal, session, **decision_evidence)
                        if dlp_operation != "clear":
                            self.record_dlp(c, existing, inspection, dlp_operation, direction="input",
                                            reason=pending_reason, decision_event_id=event_id)
                    return Authorization(self._response(c, existing, replayed=bool(seen), mcp_pin=mcp_pin))
            if existing["state"] == "reserved" and not claim:
                return Authorization(self._response(c, existing, replayed=True, mcp_pin=mcp_pin))
            if breaker_window is not None and breaker_rules and (
                    existing["state"] == "reserved" or cost <= session["budget_limit"] - session["budget_used"]):
                projected_cost = 0 if existing["state"] == "reserved" else cost
                trip = breaker_window.evaluate(breaker_rules, decision_id=existing["decision_id"], units=projected_cost)
                if trip is not None:
                    return self._deny(c, principal, session, action, digest, existing, trip.reason,
                                      breaker_trip=trip, **decision_evidence)
            if existing["state"] != "reserved":
                reserved = c.run(Statement.CHARGE_ACTIVE_SESSION,
                    (cost, session["session_id"], principal.agent_id, now(), cost)).rowcount
                if reserved != 1:
                    return self._deny(c, principal, session, action, digest, existing, "BUDGET_EXHAUSTED", **decision_evidence)
            approval_id = existing["approval_id"]
            if approval is not None:
                approval_id = approval["approval_id"]
                consumed = c.run(Statement.CONSUME_APPROVAL,
                                     (now(), approval_id, now())).rowcount
                if consumed != 1:
                    raise SocError("APPROVAL_NOT_AVAILABLE", 409)
                self.events.append(c, event_type="approval.consumed", source="security_core", actor_type="service",
                    agent_id=principal.agent_id, session_id=session["session_id"], task_id=session["task_id"],
                    request_id=action.request_id, decision_id=existing["decision_id"], policy_version=session["policy_version"],
                    details={"approval_id": approval_id})
            if claim and limit is not None:
                window.consume(limit, rate_count)
            state = "claimed" if claim else "reserved"
            scope = rate_scope(session) if claim and action.kind == "tool" else None
            c.run(Statement.ALLOW_DECISION,
                      (state, cost, approval_id, captured if claim else None, now(), existing["decision_id"], scope))
            row = c.run(Statement.DECISION_BY_ID, (existing["decision_id"],)).fetchone()
            # A successful quota check has an exact pre-claim count. Shadow
            # can reuse it only when it evaluates the same window.
            prior_rate = (limit.window_seconds, rate_count) if limit is not None else None
            event_id = self._decision_event(c, row, principal, session, prior_rate=prior_rate, **decision_evidence)
            if first_decision and dlp_operation == "mask":
                self.record_dlp(c, row, inspection, "mask", direction="input", reason="DLP_MASKED", decision_event_id=event_id)
            return Authorization(self._response(c, row, mcp_pin=mcp_pin), dispatch=claim, action=action,
                                 dlp_policy=dlp_policy, delegation=authority)

    def _decision_delegation(self, c, session, row, *, rule=None):
        if not is_delegated(session):
            if (rule is not None and rule.delegated_scopes) or protected_resource(self, row["kind"], row["name"], row["target"]):
                raise SocError("DELEGATION_REQUIRED", 403)
            return None
        live = live_delegation(self, c, session, now())
        try:
            action = ActionRequest(session_id=row["session_id"], request_id=row["request_id"],
                                   kind=row["kind"], name=row["name"], target=row["target"],
                                   arguments=json.loads(row["review_json"]))
            authority = execution_authority(self, session, action, rule or self._rule(session, action), live)
        except (TypeError, ValueError):
            raise SocError("DELEGATION_CONTEXT_CHANGED", 403) from None
        stamp = row["delegation_binding"]
        if not isinstance(stamp, str) or not hmac.compare_digest(stamp, authority.binding):
            raise SocError("DELEGATION_CONTEXT_CHANGED", 403)
        return authority

    def approve(self, decision_id: str, expected_fingerprint: str, operator):
        with self.db.write_store() as c:
            require_capability(c, operator, "respond")
            row = c.run(Statement.DECISION_BY_ID, (decision_id,)).fetchone()
            if not row or row["state"] != "pending" or row["decision"] != "REQUIRE_APPROVAL":
                raise SocError("APPROVAL_NOT_PENDING", 409)
            session = self._session(c, row["agent_id"], row["session_id"])
            if (not session or session["status"] != "active" or session["expires_at"] <= now()
                    or row["policy_version"] != session["policy_version"]
                    or row["dlp_version"] != policy_from_session(session).version
                    or taint_context_changed(row, session_mask(session))
                    or not hmac.compare_digest(row["fingerprint"], expected_fingerprint)):
                raise SocError("APPROVAL_CONTEXT_CHANGED", 409)
            try:
                self._session_inventory(c, session)
                manifest = self._manifest(session)
            except (SocError, ValidationError, ValueError):
                raise SocError("APPROVAL_CONTEXT_CHANGED", 409) from None
            rule = match_policy_rule(manifest, session["approved_task"], kind=row["kind"], name=row["name"], target=row["target"])
            if rule is None:
                raise SocError("APPROVAL_CONTEXT_CHANGED", 409)
            try:
                authority = self._decision_delegation(c, session, row, rule=rule)
            except SocError:
                raise SocError("APPROVAL_CONTEXT_CHANGED", 409) from None
            sequence = SequenceHistory(c, session).evaluate(rule.sequence_policy)
            if sequence is not None and sequence.decision == "DENY":
                raise SocError("APPROVAL_CONTEXT_CHANGED", 409)
            if not binding_matches(row["sequence_binding"], sequence.binding if sequence is not None else None):
                raise SocError("APPROVAL_CONTEXT_CHANGED", 409)
            if (row["kind"] == "tool" and is_mcp_tool(row["name"])
                    and not c.run(Statement.MCP_ACTIVE_DECISION_PIN, (decision_id,)).fetchone()):
                raise SocError("MCP_PIN_INVALIDATED", 409)
            previous = c.run(Statement.PENDING_DECISION_APPROVAL,
                                 (decision_id, now())).fetchone()
            if previous:
                return {"approval_id": previous["approval_id"], "decision_id": decision_id, "expires_at": previous["expires_at"], "replayed": True}
            approval_id, expires = new_id(), now() + self.settings.approval_ttl
            if authority is not None:
                expires = min(expires, authority.expires_at)
            c.run(Statement.INSERT_APPROVAL,
                      (approval_id, decision_id, row["fingerprint"], row["policy_version"], operator.operator_id, now(), expires))
            self.events.append(c, event_type="approval.granted", source="response", actor_type="operator", agent_id=row["agent_id"],
                actor_id=operator.operator_id, session_id=row["session_id"], task_id=row["task_id"], request_id=row["request_id"], decision_id=decision_id,
                policy_version=row["policy_version"], details={"approval_id": approval_id, "expires_at": expires})
        return {"approval_id": approval_id, "decision_id": decision_id, "expires_at": expires, "replayed": False}

    def reject(self, decision_id: str, expected_fingerprint: str, operator):
        with self.db.write_store() as c:
            require_capability(c, operator, "respond")
            row = c.run(Statement.DECISION_BY_ID, (decision_id,)).fetchone()
            if not row or row["state"] != "pending" or not hmac.compare_digest(row["fingerprint"], expected_fingerprint):
                raise SocError("APPROVAL_NOT_PENDING", 409)
            c.run(Statement.REJECT_DECISION,
                      (now(), decision_id))
            self.events.append(c, event_type="approval.rejected", source="response", actor_type="operator",
                actor_id=operator.operator_id, agent_id=row["agent_id"], session_id=row["session_id"], task_id=row["task_id"], request_id=row["request_id"],
                decision_id=decision_id, policy_version=row["policy_version"], decision="DENY", reason_code="OPERATOR_REJECTED")
        return {"decision_id":decision_id, "decision":"DENY", "reason_code":"OPERATOR_REJECTED"}

    def _claimed_row(self, c, principal, decision_id, *, memory_lease=None):
        row = c.run(Statement.CLAIMED_AGENT_DECISION, (decision_id, principal.agent_id)).fetchone()
        if row is None:
            raise SocError("EXECUTION_NOT_CLAIMED", 409)
        session = self._session(c, principal.agent_id, row["session_id"])
        active = (self._principal_active(c, principal) and session is not None and session["status"] == "active"
                  and session["expires_at"] > now() and session["policy_version"] == row["policy_version"])
        if active and self.db.circuit_breakers:
            active = containment_reason(c, session, row["kind"], row["name"], now()) is None
        if active and row["kind"] == "memory":
            active = memory_lease_matches(self._memory_lease_key, session, memory_lease, require=self.settings.production)
        if active:
            try:
                _, risk = self._session_inventory(c, session)
                manifest = self._manifest(session)
                active = row["dlp_version"] == policy_from_session(session).version
                if active and risk is not None and not row["approval_id"]:
                    active = not tier_review_required(risk, production=self.settings.production,
                        kind=row["kind"], name=row["name"], target=row["target"])
                if active:
                    self._decision_delegation(c, session, row)
                current_taint = session_mask(session)
                if active and taint_context_changed(row, current_taint):
                    rule = match_policy_rule(manifest, session["approved_task"], kind=row["kind"], name=row["name"], target=row["target"])
                    active = (not row["approval_id"] and rule is not None and policy_restriction(rule, current_taint,
                        outbound=external_egress(row["kind"], row["name"], row["target"])) is None)
            except (SocError, ValidationError, ValueError):
                active = False
        if active and row["kind"] == "tool" and is_mcp_tool(row["name"]):
            active = c.run(Statement.MCP_ACTIVE_DECISION_PIN, (decision_id,)).fetchone() is not None
        if active and row["approval_id"]:
            approval = c.run(Statement.CONSUMED_BOUND_APPROVAL,
                    (row["approval_id"], row["decision_id"], row["fingerprint"], row["policy_version"], now())).fetchone()
            active = bool(approval)
        return row, active, session

    def finish(self, c, row, outcome: ToolOutcome, *, session, safe_result=None, provenance=None, record=None):
        if outcome.decision_id != row["decision_id"] or outcome.request_id != row["request_id"] or row["state"] != "claimed":
            raise SocError("OUTCOME_CONTEXT_INVALID", 409)
        payload = outcome.model_dump(mode="json")
        c.run(Statement.INSERT_OUTCOME, (row["decision_id"], row["request_id"], outcome.status,
                      canonical_json(payload),
                      canonical_json(inspect_dlp(self, safe_result).value) if safe_result is not None else None, now()))
        state = {"SUCCEEDED": "succeeded", "FAILED": "failed", "UNKNOWN": "unknown"}[outcome.status]
        c.run(Statement.FINISH_DECISION, (state, now(), row["decision_id"]))
        if self.db.circuit_breakers and outcome.status != "SUCCEEDED":
            record_failure(c, row)
        details = {key: value for key, value in payload.items() if key not in {"schema_version", "decision_id", "request_id"}}
        if provenance is not None:
            details["provenance"] = provenance
        if record is not None:
            details.update(self.events.provenance_details(record.context_mask(session_mask(session)), record))
        event_id = self.events.append(c, event_type={"tool": "tool.outcome", "llm": "llm.outcome", "memory": "memory.outcome"}[row["kind"]],
            source="execution_gateway", actor_type="service", agent_id=row["agent_id"], session_id=row["session_id"],
            task_id=row["task_id"], request_id=row["request_id"], decision_id=row["decision_id"], policy_version=row["policy_version"],
            reason_code=outcome.reason_code, details=details,
            sequence_session=session, sequence_steps=self.events.outcome_steps(row["name"], outcome))
        if record is not None:
            store_evidence(c, session, record, event_id)
            if self.db.agent_inventory and record.mask & SENSITIVE:
                c.run(Statement.INVENTORY_OBSERVE_SENSITIVE, (row["agent_id"],))
        return payload

    def read_outcome(self, principal, decision_id, *, mcp=False, memory_lease=None):
        with self.db.read_store() as c:
            if mcp:
                c.begin_snapshot()
            if not self._principal_active(c, principal):
                raise SocError("AUTH_REQUIRED", 401)
            if mcp and not c.run(Statement.MCP_ACTIVE_DECISION_PIN, (decision_id,)).fetchone():
                return None, None
            row = c.run(Statement.ACTIVE_AGENT_OUTCOME,
                    (principal.agent_id, decision_id, now())).fetchone()
            if row:
                session = c.run(Statement.SESSION_BY_ID, (row["session_id"],)).fetchone()
                binding_session = self._session(c, principal.agent_id, row["session_id"]) if self.db.agent_inventory else None
                stored = None
                if binding_session is not None:
                    try:
                        _, risk = self._session_inventory(c, binding_session)
                    except (SocError, ValidationError, ValueError):
                        return None, None
                    if risk is not None and tier_review_required(risk, production=self.settings.production,
                            kind=row["action_kind"], name=row["action_name"], target=row["action_target"]):
                        stored = c.run(Statement.DECISION_BY_ID, (decision_id,)).fetchone()
                        if not stored or not stored["approval_id"]:
                            return None, None
                elif self.db.agent_inventory or self.settings.production:
                    return None, None
                if self.db.circuit_breakers and containment_reason(
                        c, session, row["action_kind"], row["action_name"], now()) is not None:
                    return None, None
                if row["action_kind"] == "memory" and not memory_lease_matches(
                        self._memory_lease_key, session, memory_lease, require=self.settings.production):
                    return None, None
                private = ()
                if is_delegated(session):
                    binding_session = binding_session or self._session(c, principal.agent_id, row["session_id"])
                    stored = stored or c.run(Statement.DECISION_BY_ID, (decision_id,)).fetchone()
                    if binding_session is None or stored is None:
                        return None, None
                    try:
                        authority = self._decision_delegation(c, binding_session, stored)
                    except SocError:
                        return None, None
                    private = (authority.subject,)
                elif protected_resource(self, row["action_kind"], row["action_name"], row["action_target"]):
                    return None, None
                result = inspect_dlp(self, json.loads(row["safe_result"]), extra_secrets=private).value if row["safe_result"] else None
                return json.loads(row["payload"]), result
        return None, None

    def tools(self, principal, session_id):
        with self.db.read_store() as c:
            session = self._session(c, principal.agent_id, session_id)
            if not self._principal_active(c, principal) or not session or session["status"] != "active" or session["expires_at"] <= now():
                return []
            try:
                _, risk = self._session_inventory(c, session)
                manifest = self._manifest(session)
                live = live_delegation(self, c, session, now())
            except (SocError, ValueError, ValidationError):
                return []
            return [{**tool_definition(rule.name, mcp=True), "requires_approval": rule.require_approval or (
                        risk is not None and tier_review_required(risk, production=self.settings.production,
                        kind=rule.kind, name=rule.name, target=rule.targets[0]))}
                    for rule in manifest.rules if rule.kind == "tool" and rule.name in TOOL_MODELS
                    and session["approved_task"] in rule.tasks
                    and self._has_visible_resource(rule, live)
                    and (rule.name != STORE_CATALOG_LOOKUP or self.settings.catalogue_url)
                    and (not self.db.circuit_breakers or containment_reason(c, session, "tool", rule.name, now()) is None)]

    def _has_visible_resource(self, rule, live):
        if live is None:
            return not rule.delegated_scopes and any(not protected_resource(self, rule.kind, rule.name, target)
                                                     for target in rule.targets)
        grant = live.record.grant
        needed = TOOL_SCOPES[rule.name]
        return (needed in grant.scopes and needed in rule.delegated_scopes
                and any(resource is not None and resource.end_user_id == grant.end_user_id and needed in resource.scopes
                        for resource in (self.settings.delegation_resources.get(f"{rule.name}:{target}")
                                         for target in rule.targets)))

    def mcp_tools_for_lease(self, principal, session_id, name=None):
        with self.db.read_store() as c:
            c.begin_snapshot()
            session = self._session(c, principal.agent_id, session_id)
            if (not self._principal_active(c, principal) or not session or session["status"] != "active"
                    or session["expires_at"] <= now() or is_delegated(session)):
                return None, []
            try:
                _, risk = self._session_inventory(c, session)
                manifest = self._manifest(session)
            except (SocError, ValueError, ValidationError):
                return None, []
            tools = []
            for rule in manifest.rules:
                route = mcp_route(rule.name) if rule.kind == "tool" else None
                if (route is None or (name is not None and rule.name != name)
                        or route[0] not in rule.targets or session["approved_task"] not in rule.tasks):
                    continue
                if self.db.circuit_breakers and containment_reason(c, session, "tool", rule.name, now()) is not None:
                    continue
                try:
                    pin = pin_for_tool(c, rule.name)
                except SocError:
                    continue
                if pin is not None and pin.status == "active" and configured_endpoint(self.settings, pin) is not None:
                    review = risk is not None and tier_review_required(risk, production=self.settings.production,
                        kind="tool", name=rule.name, target=route[0])
                    tools.append((pin, rule.require_approval or review))
            return session, tools

    def observe(self, principal, data: RuntimeObservation):
        with self.db.write_store() as c:
            session = self._session(c, principal.agent_id, data.session_id)
            if not self._principal_active(c, principal) or not session or session["status"] != "active" or session["expires_at"] <= now():
                raise SocError("SESSION_NOT_AVAILABLE", 403)
            self._session_inventory(c, session)
            live = live_delegation(self, c, session, now())
            private = (live.record.grant.end_user_id,) if live is not None else ()
            if inspect_for_core(self, data.observation_id, extra_secrets=private):
                raise SocError("SENSITIVE_METADATA_BLOCKED", 422)
            event_id = self.events.append(c, event_type="runtime.observation", source="runtime_sdk", actor_type="agent",
                actor_id=principal.key_id, agent_id=principal.agent_id, session_id=session["session_id"], task_id=session["task_id"], policy_version=session["policy_version"],
                dedup_key=f"observation:{principal.agent_id}:{data.session_id}:{data.observation_id}",
                details={"category": data.category, "result": data.result, "byte_count": data.byte_count, "provenance": "agent_reported",
                         "content_origin":data.content_origin or "unknown", "content_trust":"agent_reported_untrusted"})
        return {"event_id": event_id, "provenance": "agent_reported"}

    def ingest(self, principal, data):
        # This SDK path records supplied content evidence without delivering the content to an adapter.
        with self.db.write_store() as c:
            session = self._session(c, principal.agent_id, data.session_id)
            if not self._principal_active(c, principal) or not session or session["status"] != "active" or session["expires_at"] <= now():
                raise SocError("SESSION_NOT_AVAILABLE", 403)
            self._session_inventory(c, session)
            live = live_delegation(self, c, session, now())
            private = (live.record.grant.end_user_id,) if live is not None else ()
            inspection = inspect_dlp(self, data.content, extra_secrets=private)
            record = evidence(Source.SDK_INPUT, sensitive=bool(inspection.counts))
            taint = record.context_mask(session_mask(session))
            event_id = self.events.append(c, event_type="data.context_ingested", source="runtime_sdk", actor_type="service",
                agent_id=principal.agent_id, session_id=session["session_id"], task_id=session["task_id"],
                policy_version=session["policy_version"], details={**self.events.provenance_details(taint, record),
                    "reported_origin": data.content_origin, "categories": inspection.categories})
            store_evidence(c, session, record, event_id)
            if self.db.agent_inventory and record.mask & SENSITIVE:
                c.run(Statement.INVENTORY_OBSERVE_SENSITIVE, (principal.agent_id,))
            return {"provenance_id": record.provenance_id, "source": record.source.value,
                    "labels": record.trust_labels, "taint": labels(taint)}
