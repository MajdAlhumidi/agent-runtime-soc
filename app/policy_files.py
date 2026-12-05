"""Strict, bounded declarative policy files and snapshot-only evidence replay."""
import hmac
import json
import math

from pydantic import ValidationError
import yaml

from .actions import match_policy_rule, normalize_action
from .audit import journal_tail_matches
from .errors import SocError
from .delegation import protected_resource
from .governance import current_policy, inspect_manifest, manifest_from_row, rule_diff
from .guardrails import inspect_for_core
from .identity import require_capability
from .policy_validation import MAX_POLICY_BYTES, ToolRateWindow
from .provenance import external_egress, policy_restriction
from .schemas import ActionRequest, PolicyManifest
from .security import fingerprint
from .storage.statements import Statement


def _reject_duplicate_keys(items):
    result = {}
    for key, value in items:
        if not isinstance(key, str) or key in result:
            raise ValueError("Expected unique string keys")
        result[key] = value
    return result


class PolicyLoader(yaml.SafeLoader):
    def __init__(self, stream):
        super().__init__(stream)
        self.depth = self.nodes = 0

    def compose_node(self, parent, index):
        self.nodes += 1
        self.depth += 1
        event = self.peek_event()
        if self.depth > 24 or self.nodes > 8192 or getattr(event, "anchor", None) is not None:
            raise ValueError("Policy YAML exceeds its structural limits")
        node = super().compose_node(parent, index)
        self.depth -= 1
        return node

    def construct_mapping(self, node, deep=False):
        return _reject_duplicate_keys(self.construct_pairs(node, deep=deep))


def _check_json_shape(root):
    pending = [(root, 0)]
    visited = 0
    while pending:
        value, depth = pending.pop()
        visited += 1
        if depth > 24 or visited > 8192:
            raise ValueError("Policy exceeds structural limits")
        if isinstance(value, dict):
            pending.extend((part, depth + 1) for part in value.values())
        elif isinstance(value, list):
            pending.extend((part, depth + 1) for part in value)
        elif type(value) not in (str, int, float, bool, type(None)) or (
            isinstance(value, float) and not math.isfinite(value)
        ):
            raise ValueError("Policy requires JSON-compatible scalars")


def load_policy_file(data):
    try:
        if len(data.content.encode("utf-8")) > MAX_POLICY_BYTES:
            raise ValueError("Policy file too large")
        candidate = (json.loads(data.content, object_pairs_hook=_reject_duplicate_keys)
                     if data.format == "json" else yaml.load(data.content, Loader=PolicyLoader))
        _check_json_shape(candidate)
        if not isinstance(candidate, dict) or type(candidate.get("schema_version")) is not int:
            raise ValueError("Specify the policy file schema version")
        return PolicyManifest.model_validate(candidate)
    except (ValueError, TypeError, OverflowError, RecursionError, yaml.YAMLError):
        raise SocError("POLICY_FILE_INVALID", 422) from None


def _replay_arguments(core, row, agent_id):
    """Recover only explicit, DLP-clear tool arguments bound to this decision."""
    if row["kind"] != "tool" or row["approved_task"] is None:
        return None
    args = json.loads(row["review_json"])
    if not isinstance(args, dict) or not args or inspect_for_core(core, args):
        return None
    action = normalize_action(ActionRequest(
        session_id=row["session_id"], request_id=row["request_id"], kind=row["kind"],
        name=row["name"], target=row["target"], arguments=args,
    ))
    bound = fingerprint({"agent": agent_id, "session": row["session_id"], "task": row["task_id"],
        "kind": action.kind, "name": action.name, "target": action.target, "arguments": action.arguments,
        "dlp_version": row["dlp_version"], "dlp_counts": {},
        **({"taint_mask": row["taint_mask"]} if row["taint_mask"] else {})})
    return action if hmac.compare_digest(bound, row["fingerprint"]) else None


def _replay_result(core, repository, manifest, row, agent_id):
    # A journal observation with its bound safe arguments is required. These
    # checks deliberately leave missing or masked historical evidence unknown.
    try:
        event = json.loads(row["payload"])
        details = event["details"]
        if (event["source"] != "security_core" or event["actor_type"] != "agent"
                or event["event_type"] != "policy.decision" or event["agent_id"] != agent_id
                or event["decision_id"] != row["decision_id"] or event["session_id"] != row["session_id"]
                or event["policy_version"] != row["policy_version"] or details["action"] != row["name"]
                or details["target"] != row["target"] or "audit_redaction" in details or details.get("delegated") is True):
            return "unavailable"
        action = _replay_arguments(core, row, agent_id)
    except (ValueError, ValidationError, KeyError, TypeError, RecursionError):
        return "unavailable"
    if action is None:
        return "unavailable"
    rule = match_policy_rule(manifest, row["approved_task"], kind=action.kind, name=action.name, target=action.target)
    if rule is None or rule.delegated_scopes or protected_resource(core, action.kind, action.name, action.target):
        return "would_deny"
    restriction = policy_restriction(rule, row["taint_mask"],
                                     outbound=external_egress(action.kind, action.name, action.target))
    if restriction is not None and restriction.decision == "DENY":
        return "would_deny"
    parameters = rule.parameter_policy
    if parameters is not None:
        if parameters.destination is not None:
            return "unavailable"  # The historical connector destination was not captured.
        if parameters.denial(action.arguments, None):
            return "would_deny"
        if parameters.rate_limit is not None:
            session = dict(row, agent_id=agent_id)
            window = ToolRateWindow(repository, session, action.name, captured=row["occurred_at"])
            if window.historical_count(parameters.rate_limit, excluding=row["decision_id"],
                                       before_seq=row["seq"]) >= parameters.rate_limit.max_calls:
                return "would_deny"
    if rule.sequence_policy is not None or manifest.circuit_breakers or manifest.risk_controls is not None:
        return "unavailable"  # Historical sequence, circuit, and inventory context is not reconstructed.
    return "would_require_approval" if restriction is not None or rule.require_approval else "would_allow"


def preview_policy(core, operator, agent_id, operation, data):
    with core.db.read_store() as repository:
        repository.begin_snapshot()
        require_capability(repository, operator, "read")
        candidate = load_policy_file(data)
        if inspect_for_core(core, candidate.model_dump(mode="json")):
            raise SocError("SENSITIVE_METADATA_BLOCKED", 422)
        base = current_policy(repository, agent_id)
        result = {"operation": operation, "active_version": base["version"],
                  "candidate_digest": fingerprint(candidate.model_dump(mode="json")),
                  "validation": inspect_manifest(core, candidate)}
        if operation == "diff":
            baseline = manifest_from_row(base)
            if inspect_for_core(core, baseline.model_dump(mode="json")):
                raise SocError("SENSITIVE_METADATA_BLOCKED", 422)
            result["rule_diff"] = rule_diff(baseline, candidate)
        elif operation == "dry-run":
            if not result["validation"]["supported"]:
                raise SocError("POLICY_CONTAINS_UNSUPPORTED_RULES", 422)
            if not journal_tail_matches(repository):
                raise SocError("JOURNAL_INTEGRITY_FAILED", 409)
            totals = dict.fromkeys(("would_allow", "would_deny", "would_require_approval", "unavailable"), 0)
            rows = repository.run(Statement.POLICY_REPLAY_EVENTS, (agent_id, data.before, data.limit)).fetchall()
            for row in rows:
                totals[_replay_result(core, repository, candidate, row, agent_id)] += 1
            result.update(observations=len(rows), results=totals, before=rows[-1]["seq"] if rows else None)
        return result
