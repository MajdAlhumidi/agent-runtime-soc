"""Candidate selection and evidence-only evaluation inside the live transaction."""
import hmac

from .actions import match_policy_rule, tool_destination
from .policy_validation import ToolRateWindow
from .errors import SocError
from .delegation import execution_authority
from .governance import _base, manifest_from_row, require_shadow_binding, require_supported, shadow_candidate_view
from .identity import require_capability
from .provenance import SENSITIVE, external_egress, labels, policy_restriction
from .risk_tiering import requires_review
from .security import now
from .sequence_policy import SequenceHistory
from .storage.statements import Statement


def select_candidate(core, operator, agent_id, data):
    with core.db.write_store() as repository:
        require_capability(repository, operator, "manage")
        change = repository.run(Statement.POLICY_CHANGE_BY_ID, (data.change_id,)).fetchone()
        if not change or change["agent_id"] != agent_id:
            raise SocError("POLICY_CHANGE_NOT_FOUND", 404)
        if not hmac.compare_digest(change["candidate_digest"], data.candidate_digest):
            raise SocError("POLICY_CANDIDATE_CHANGED", 409)
        require_shadow_binding(repository, agent_id, data.change_id, data.candidate_digest)
        if change["state"] not in {"draft", "reviewed"}:
            raise SocError("SHADOW_CANDIDATE_UNAVAILABLE", 409)
        base = _base(repository, agent_id, change["base_version"], change["base_digest"])
        require_supported(core, manifest_from_row(change, "candidate_manifest", "candidate_digest"))

        active_args = (agent_id, base["version"])
        previous = repository.run(Statement.ACTIVE_POLICY_SHADOW, active_args).fetchone()
        if previous and previous["change_id"] == data.change_id:
            return shadow_candidate_view(previous)

        selected = now()
        repository.run(Statement.STOP_SHADOW_FOR_AGENT, (selected, agent_id))
        repository.run(Statement.SELECT_POLICY_SHADOW, (agent_id, data.change_id, data.candidate_digest, selected))
        core.events.append(repository, event_type="policy.shadow_selected", source="governance",
            actor_type="operator", actor_id=operator.operator_id, agent_id=agent_id, policy_version=base["version"],
            details={"candidate_version": data.change_id, "candidate_digest": data.candidate_digest,
                     "previous_candidate_version": previous["change_id"] if previous else None})
        return shadow_candidate_view(repository.run(Statement.ACTIVE_POLICY_SHADOW, active_args).fetchone())


def stop_candidate(core, operator, agent_id, change_id):
    with core.db.write_store() as repository:
        require_capability(repository, operator, "manage")
        stopped = repository.run(Statement.STOP_SHADOW_BY_CHANGE, (now(), agent_id, change_id))
        if stopped.rowcount != 1:
            raise SocError("SHADOW_CANDIDATE_NOT_SELECTED", 409)
        core.events.append(repository, event_type="policy.shadow_stopped", source="governance",
            actor_type="operator", actor_id=operator.operator_id, agent_id=agent_id,
            details={"candidate_version": change_id})


def _candidate_result(core, repository, manifest, session, action, mask, history, decision, prior_rate, delegation):
    rule = match_policy_rule(manifest, session["approved_task"], kind=action.kind, name=action.name, target=action.target)
    if rule is None:
        return "would_deny"
    try:
        authority = execution_authority(core, session, action, rule, delegation)
    except (SocError, ValueError):
        return "would_deny"
    restriction = policy_restriction(rule, mask, outbound=external_egress(action.kind, action.name, action.target))
    if restriction is not None and restriction.decision == "DENY":
        return "would_deny"
    sequence = history.evaluate(rule.sequence_policy)
    if sequence is not None and sequence.decision == "DENY":
        return "would_deny"
    parameters = rule.parameter_policy
    if parameters is not None:
        destination = tool_destination(core.settings, action.name)
        if parameters.denial(action.arguments, destination):
            return "would_deny"
        limit = parameters.rate_limit
        if limit is not None:
            if prior_rate is not None and prior_rate[0] == limit.window_seconds:
                count = prior_rate[1]
            else:
                window = ToolRateWindow(repository, session, action.name, captured=decision["claimed_at"])
                count = window.historical_count(limit, excluding=decision["decision_id"])
            if count >= limit.max_calls:
                return "would_deny"
    if sequence is not None or restriction is not None or rule.require_approval or (authority is not None and authority.requires_approval):
        return "would_require_approval"
    return "would_allow"


def _verified_candidate(candidate, session):
    if (not hmac.compare_digest(candidate["base_digest"], session["digest"])
            or not hmac.compare_digest(candidate["selected_digest"], candidate["candidate_digest"])):
        raise SocError("INVALID_POLICY", 409)
    return manifest_from_row(candidate, "candidate_manifest", "candidate_digest")


def candidate_tracks_breakers(repository, session):
    candidate = repository.run(Statement.ACTIVE_POLICY_SHADOW, (session["agent_id"], session["policy_version"])).fetchone()
    if candidate is None:
        return False
    try:
        return bool(_verified_candidate(candidate, session).circuit_breakers)
    except (SocError, TypeError):
        return False


def _candidate_tier(core, context, manifest, session, action, mask, delegation, effective_risk):
    risk = context.assess(manifest, budget=session["budget_limit"], delegated=delegation is not None,
                          sensitive=bool(mask & SENSITIVE))
    denial = context.denial(risk, production=core.settings.production,
                            budget=session["budget_limit"], prospective=True)
    review = requires_review(risk, production=core.settings.production, kind=action.kind,
                             name=action.name, target=action.target)
    evidence = None
    if risk != effective_risk or manifest.risk_controls is not None or denial or review:
        evidence = {**risk.evidence(), "gate_reason": denial, "requires_action_review": review,
                    "requires_owner_and_reviewed_policy": core.settings.production and risk.elevated}
    return denial, review, evidence


def record_evaluation(core, repository, session, action, decision, *, history=None, prior_rate=None,
                      delegation=None, breaker_window=None, inventory_context=None, effective_risk=None):
    """Observe an eligible first decision. The return path has no authority."""
    candidate = repository.run(
        Statement.ACTIVE_POLICY_SHADOW, (decision["agent_id"], session["policy_version"])
    ).fetchone()
    if candidate is None:
        return
    mask = decision["taint_mask"]
    candidate_trip = None
    candidate_risk = None
    tracks = False
    try:
        manifest = _verified_candidate(candidate, session)
    except (SocError, TypeError):
        result = "unavailable"
    else:
        tracks = bool(manifest.circuit_breakers)
        result = _candidate_result(core, repository, manifest, session, action, mask,
                                   history or SequenceHistory(repository, session), decision, prior_rate, delegation)
        if inventory_context is not None:
            reason, review, candidate_risk = _candidate_tier(core, inventory_context, manifest, session, action,
                                                             mask, delegation, effective_risk)
            if reason is not None:
                result = "would_deny"
            elif review and result == "would_allow":
                result = "would_require_approval"
        if result == "would_allow" and tracks and breaker_window is not None:
            candidate_trip = breaker_window.evaluate_candidate(manifest, decision)
            if candidate_trip is not None:
                result = "would_deny"
    core.events.append(repository, event_type="policy.shadow_evaluated", source="policy_shadow",
        actor_type="service", agent_id=decision["agent_id"], decision_id=decision["decision_id"],
        policy_version=session["policy_version"], dedup_key=f"shadow:{decision['decision_id']}",
        details={"kind": action.kind, "action": action.name, "effective_version": session["policy_version"],
                 "effective_result": decision["decision"], "effective_reason_code": decision["reason_code"],
                 "candidate_version": candidate["change_id"], "would_be_decision": result, "taint": labels(mask),
                 **({"delegated": True} if delegation is not None else {}),
                 **({"candidate_risk": candidate_risk} if candidate_risk is not None else {}),
                 **({"circuit_breaker": candidate_trip.evidence()} if candidate_trip is not None else {})})
    return True if tracks and breaker_window is not None else None
