"""Versioned draft, independent review, and exact activation of local policies."""
from functools import lru_cache
import hmac
from pydantic import ValidationError
from .actions import STORE_CATALOG_LOOKUP, TOOL_MODELS, mcp_route
from .delegation import MEMORY_SCOPES, MEMORY_TARGET
from .mcp_registry import invalidate_unclaimed, injection_signals, verified_descriptor
from .errors import SocError
from .guardrails import inspect_dlp, inspect_for_core
from .identity import CAPABILITIES, require_capability
from .inventory import link_policy
from .schemas import PolicyManifest
from .security import canonical_json, fingerprint, new_id, now
from .storage.statements import Statement


@lru_cache(maxsize=64)
def verified_manifest(serialized, digest):
    # The complete immutable bytes and digest are both cache keys. A changed
    # row misses the cache and is verified before it can grant any authority.
    manifest = PolicyManifest.model_validate_json(serialized)
    if not isinstance(digest, str) or not hmac.compare_digest(fingerprint(manifest.model_dump(mode="json")), digest):
        raise ValueError("Policy integrity check failed")
    return manifest


def manifest_from_row(row, manifest_field="manifest", digest_field="digest"):
    try:
        return verified_manifest(row[manifest_field], row[digest_field])
    except (ValidationError, TypeError, ValueError, RecursionError):
        raise SocError("INVALID_POLICY", 409) from None


def inspect_manifest(core, manifest):
    """Report supported adapter coverage without attempting any operation."""
    invalid, warnings = set(), set()
    sequence_predicates = 0
    supported_models = {"soc-fixture-sales"}
    if core.settings.enable_external_llm:
        supported_models.add(core.settings.upstream_model)
    for rule in manifest.rules:
        route = mcp_route(rule.name) if rule.kind == "tool" else None
        if rule.kind == "tool" and rule.name not in TOOL_MODELS:
            if route is None:
                invalid.add("UNSUPPORTED_TOOL")
            elif route[0] not in core.settings.mcp_endpoints or set(rule.targets) != {route[0]}:
                invalid.add("MCP_ROUTE_NOT_CONFIGURED")
        if (rule.parameter_policy is not None and rule.parameter_policy.destination is not None
                and rule.name != STORE_CATALOG_LOOKUP and route is None):
            invalid.add("POLICY_DESTINATION_UNSUPPORTED")
        if rule.kind == "tool" and rule.name == STORE_CATALOG_LOOKUP and not core.settings.catalogue_url:
            invalid.add("CATALOGUE_NOT_CONFIGURED")
        if rule.kind == "llm" and (rule.name != "chat_completions" or not set(rule.targets) <= supported_models):
            invalid.add("MODEL_NOT_CONFIGURED")
        if rule.kind == "memory" and (rule.name not in MEMORY_SCOPES or set(rule.targets) != {MEMORY_TARGET}):
            invalid.add("UNSUPPORTED_MEMORY_ADAPTER")
        if rule.require_approval and rule.kind != "tool":
            invalid.add("APPROVAL_MODE_UNSUPPORTED")
        if rule.kind == "tool" and rule.name == "discount_apply" and not rule.require_approval:
            warnings.add("DISCOUNT_WITHOUT_HUMAN_APPROVAL")
        if rule.sequence_policy is not None:
            sequence_predicates += len(rule.sequence_policy.predicates)
    return {"supported": not invalid, "errors": sorted(invalid), "warnings": sorted(warnings),
            "rule_count": len(manifest.rules),
            **({"sequence_predicates": sequence_predicates} if sequence_predicates else {})}


def current_policy(c, agent_id):
    row = c.run(Statement.EFFECTIVE_POLICY, (agent_id,)).fetchone()
    if not row:
        raise SocError("AGENT_NOT_FOUND", 404)
    return row


def require_supported(core, manifest):
    if inspect_for_core(core, manifest.model_dump(mode="json")):
        raise SocError("SENSITIVE_METADATA_BLOCKED", 422)
    if not inspect_manifest(core, manifest)["supported"]:
        raise SocError("POLICY_CONTAINS_UNSUPPORTED_RULES", 422)


def policy_subject(core, operator_id):
    subject = core.settings.policy_operator_subjects.get(operator_id)
    if subject is None and core.settings.production:
        raise SocError("POLICY_OPERATOR_SUBJECT_REQUIRED", 403)
    return fingerprint({"policy_subject": subject}) if subject is not None else None


def verify_review_actors(core, c, row):
    if not core.settings.production:
        return
    for actor_column, subject_column, capability in (
        ("created_by", "author_subject", "manage"),
        ("reviewed_by", "reviewer_subject", "review_policy"),
    ):
        actor = row[actor_column]
        credential = c.run(Statement.OPERATOR_CREDENTIAL, (actor,)).fetchone()
        if (credential is None or credential["revoked_at"] is not None or credential["expires_at"] <= now()
                or capability not in CAPABILITIES.get(credential["role"], ())
                or row[subject_column] is None
                or actor not in core.settings.policy_operator_subjects
                or row[subject_column] != policy_subject(core, actor)):
            raise SocError("POLICY_REVIEW_ACTOR_CHANGED", 409)


def independent_reviewer(core, row, operator):
    reviewer = policy_subject(core, operator.operator_id)
    author = policy_subject(core, row["created_by"])
    if core.settings.production and row["author_subject"] != author:
        raise SocError("POLICY_REVIEW_ACTOR_CHANGED", 409)
    if row["created_by"] == operator.operator_id or (author is not None and reviewer == author):
        raise SocError("INDEPENDENT_REVIEW_REQUIRED", 409)
    return reviewer


def has_independent_review(row):
    return (row["state"] == "reviewed" and bool(row["reviewed_by"]) and row["reviewed_by"] != row["created_by"]
            and (row["author_subject"] is None or row["reviewer_subject"] != row["author_subject"]))


def _base(c, agent_id, version, digest=None):
    row = current_policy(c, agent_id)
    manifest_from_row(row)
    if row["version"] != version or (digest is not None and row["digest"] != digest):
        raise SocError("POLICY_BASE_CHANGED", 409)
    return row


def rule_diff(base, candidate):
    before = {(r.kind,r.name):r.model_dump(mode="json") for r in base.rules}
    after = {(r.kind,r.name):r.model_dump(mode="json") for r in candidate.rules}
    before.update({("circuit_breaker", rule.id): rule.model_dump(mode="json") for rule in base.circuit_breakers})
    after.update({("circuit_breaker", rule.id): rule.model_dump(mode="json") for rule in candidate.circuit_breakers})
    if base.risk_controls is not None:
        before[("risk_controls", "inventory")] = base.risk_controls.model_dump(mode="json")
    if candidate.risk_controls is not None:
        after[("risk_controls", "inventory")] = candidate.risk_controls.model_dump(mode="json")
    changes = []
    for kind,name in sorted(set(before) | set(after)):
        old,new = before.get((kind,name)),after.get((kind,name))
        if old != new:
            changes.append({"kind":kind,"name":name,"change":"added" if old is None else "removed" if new is None else "modified",
                            "before":old,"after":new})
    return changes


def shadowed_digest(c, agent_id, digest):
    return c.run(Statement.SHADOW_HISTORY_BY_DIGEST, (agent_id, digest)).fetchone() is not None


def require_shadow_binding(c, agent_id, change_id, digest):
    binding = c.run(Statement.SHADOW_PINNED_DIGEST, (agent_id, change_id)).fetchone()
    if binding and (not isinstance(binding["candidate_digest"], str)
                    or not hmac.compare_digest(binding["candidate_digest"], digest)):
        raise SocError("POLICY_CANDIDATE_CHANGED", 409)


def shadow_candidate_view(row):
    if row is None:
        return None
    return {"change_id": row["change_id"], "candidate_digest": row["selected_digest"],
            "effective_version": row["base_version"], "candidate_version": row["change_id"],
            "selected_at": row["selected_at"]}


def change_view(core, c, row, active_version):
    manifest = manifest_from_row(row, "candidate_manifest", "candidate_digest")
    base = c.run(Statement.POLICY_BY_VERSION, (row["agent_id"],row["base_version"])).fetchone()
    try:
        if base is None or base["digest"] != row["base_digest"]:
            raise SocError("INVALID_POLICY",409)
        diff = rule_diff(manifest_from_row(base), manifest)
    except SocError:
        diff = None
    return {**{key: row[key] for key in row.keys() if key not in {"candidate_manifest", "tenant_id", "author_subject", "reviewer_subject"}},
            "policy": manifest.model_dump(mode="json"), "validation": inspect_manifest(core, manifest),
            "rule_diff": diff, "shadowed": shadowed_digest(c, row["agent_id"], row["candidate_digest"]),
            "stale": row["state"] in {"draft", "reviewed"} and row["base_version"] != active_version}


def policy_history(core, operator, agent_id):
    with core.db.read_store() as c:
        c.begin_snapshot()
        require_capability(c, operator, "read")
        active = current_policy(c, agent_id)["version"]
        rows = c.run(Statement.POLICY_HISTORY, (agent_id,)).fetchall()
        versions = []
        for row in rows:
            try:
                manifest = manifest_from_row(row)
                versions.append({"version":row["version"], "digest":row["digest"], "created_at":row["created_at"],
                                 "policy":manifest.model_dump(mode="json"), "validation":inspect_manifest(core, manifest)})
            except SocError:
                versions.append({"version":row["version"], "digest":row["digest"], "created_at":row["created_at"],
                                 "policy":None, "validation":{"supported":False,"errors":["INVALID_POLICY"],"warnings":[],"rule_count":0}})
        changes = c.run(Statement.POLICY_CHANGE_HISTORY, (agent_id,)).fetchall()
        shadow = c.run(Statement.ACTIVE_POLICY_SHADOW, (agent_id, active)).fetchone()
        return {"agent_id":agent_id, "active_version":active, "versions":versions,
                "shadow_candidate": shadow_candidate_view(shadow),
                "changes":[change_view(core, c, row, active) for row in changes]}


def create_draft(core, operator, agent_id, data, *, rollback=False):
    with core.db.write_store() as c:
        require_capability(c, operator, "manage")
        subject = policy_subject(core, operator.operator_id)
        base = _base(c, agent_id, data.expected_version)
        source_version = None
        if rollback:
            source_version = data.source_version
            old = c.run(Statement.POLICY_BY_VERSION, (agent_id, source_version)).fetchone()
            if not old or source_version >= base["version"]:
                raise SocError("ROLLBACK_VERSION_NOT_AVAILABLE", 409)
            manifest = manifest_from_row(old)
        else:
            manifest = data.policy
        require_supported(core, manifest)
        canonical = manifest.model_dump(mode="json")
        digest = fingerprint(canonical)
        change_id = new_id()
        c.run(Statement.INSERT_POLICY_CHANGE,
                  (change_id, agent_id, base["version"], base["digest"], canonical_json(canonical), digest, source_version,
                   operator.operator_id, now(), subject))
        core.events.append(c, event_type="policy.draft_created", source="governance", actor_type="operator",
            actor_id=operator.operator_id, agent_id=agent_id, policy_version=base["version"],
            details={"change_id":change_id, "candidate_digest":digest, "source_version":source_version})
        return change_view(core, c, c.run(Statement.POLICY_CHANGE_BY_ID, (change_id,)).fetchone(), base["version"])


def _change(c, change_id, digest):
    row = c.run(Statement.POLICY_CHANGE_BY_ID, (change_id,)).fetchone()
    if not row:
        raise SocError("POLICY_CHANGE_NOT_FOUND", 404)
    if not hmac.compare_digest(row["candidate_digest"], digest):
        raise SocError("POLICY_CANDIDATE_CHANGED", 409)
    return row


def review_draft(core, operator, change_id, data):
    with core.db.write_store() as c:
        require_capability(c, operator, "review_policy")
        row = _change(c, change_id, data.candidate_digest)
        if row["state"] != "draft":
            raise SocError("POLICY_CHANGE_NOT_DRAFT", 409)
        reviewer = independent_reviewer(core, row, operator)
        _base(c, row["agent_id"], row["base_version"], row["base_digest"])
        manifest = manifest_from_row(row, "candidate_manifest", "candidate_digest")
        if data.verdict == "approve":
            require_supported(core, manifest)
        state = "reviewed" if data.verdict == "approve" else "rejected"
        c.run(Statement.REVIEW_POLICY_CHANGE, (state, operator.operator_id, now(), change_id, reviewer))
        if state == "rejected":
            c.run(Statement.STOP_SHADOW_BY_CHANGE, (now(), row["agent_id"], change_id))
        core.events.append(c, event_type="policy.reviewed" if state == "reviewed" else "policy.rejected",
            source="governance", actor_type="operator", actor_id=operator.operator_id, agent_id=row["agent_id"],
            policy_version=row["base_version"], details={"change_id":change_id, "candidate_digest":data.candidate_digest, "verdict":data.verdict})
        return change_view(core, c, c.run(Statement.POLICY_CHANGE_BY_ID, (change_id,)).fetchone(), row["base_version"])


def activate_draft(core, operator, change_id, data):
    with core.db.write_store() as c:
        require_capability(c, operator, "manage")
        row = _change(c, change_id, data.candidate_digest)
        if not has_independent_review(row):
            raise SocError("POLICY_CHANGE_NOT_REVIEWED", 409)
        policy_subject(core, operator.operator_id)
        verify_review_actors(core, c, row)
        base = _base(c, row["agent_id"], row["base_version"], row["base_digest"])
        manifest = manifest_from_row(row, "candidate_manifest", "candidate_digest")
        require_supported(core, manifest)
        require_shadow_binding(c, row["agent_id"], change_id, data.candidate_digest)
        if data.reason is None and shadowed_digest(c, row["agent_id"], row["candidate_digest"]):
            raise SocError("SHADOW_PROMOTION_REASON_REQUIRED", 422)
        if data.reason is not None and inspect_for_core(core, data.reason):
            raise SocError("SENSITIVE_METADATA_BLOCKED", 422)
        next_version = base["version"] + 1
        c.run(Statement.INSERT_POLICY, (row["agent_id"], next_version,
                  canonical_json(manifest.model_dump(mode="json")), row["candidate_digest"], now()))
        risk = link_policy(core, c, row["agent_id"], base["version"], next_version, manifest, reviewed=True)
        c.run(Statement.SET_POLICY_VERSION, (next_version, row["agent_id"]))
        c.run(Statement.ACTIVATE_POLICY_CHANGE,
                  (operator.operator_id, now(), next_version, change_id))
        c.run(Statement.STOP_SHADOW_FOR_AGENT, (now(), row["agent_id"]))
        details = {"change_id": change_id, "candidate_digest": row["candidate_digest"],
                   "reviewed_by": row["reviewed_by"], "previous_version": base["version"],
                   "source_version": row["source_version"]}
        if risk is not None:
            details["risk"] = risk.evidence()
        if data.reason is not None:
            details["reason"] = data.reason
        core.events.append(c, event_type="policy.activated", source="governance", actor_type="operator", actor_id=operator.operator_id,
            agent_id=row["agent_id"], policy_version=next_version, details=details)
        return change_view(core, c, c.run(Statement.POLICY_CHANGE_BY_ID, (change_id,)).fetchone(), next_version)


def _mcp_base(c, alias, expected_version, expected_generation=None):
    row = c.run(Statement.MCP_TOOL_STATE, (alias,)).fetchone()
    observed = (row["active_version"], row["generation"]) if row is not None else (0, 0)
    if observed[0] != expected_version or (expected_generation is not None and observed[1] != expected_generation):
        raise SocError("MCP_PIN_BASE_CHANGED", 409)
    return observed


def _mcp_server(core, c, server_id, server_name, server_version, expected_digest=None):
    endpoint = core.settings.mcp_endpoints.get(server_id)
    if endpoint is None:
        raise SocError("MCP_SERVER_NOT_CONFIGURED", 409)
    digest = core.settings.mcp_endpoint_digests[server_id]
    if expected_digest is not None and not hmac.compare_digest(digest, expected_digest):
        raise SocError("MCP_SERVER_CONFIGURATION_CHANGED", 409)
    row = c.run(Statement.MCP_SERVER, (server_id,)).fetchone()
    if row and (row["server_name"], row["server_version"], row["endpoint_digest"]) != (server_name, server_version, digest):
        raise SocError("MCP_SERVER_IDENTITY_CONFLICT", 409)
    return digest, row is not None


def _mcp_descriptor(serialized, descriptor_digest):
    try:
        descriptor, _ = verified_descriptor(serialized, descriptor_digest)
        return descriptor
    except (ValueError, TypeError, RecursionError):
        raise SocError("MCP_DESCRIPTOR_INVALID", 422) from None


def _mcp_candidate_digest(fields):
    return fingerprint({key: fields[key] for key in (
        "alias", "base_version", "base_generation", "server_id", "server_name", "server_version",
        "endpoint_digest", "descriptor_digest", "justification",
    )})


def _mcp_change(c, change_id):
    row = c.run(Statement.MCP_CHANGE_BY_ID, (change_id,)).fetchone()
    if row is None:
        raise SocError("MCP_PIN_CHANGE_NOT_FOUND", 404)
    return row


def _mcp_change_view(core, row):
    result = {key: row[key] for key in row.keys()
              if key not in {"tenant_id", "author_subject", "reviewer_subject", "endpoint_digest", "descriptor"}}
    result["descriptor"] = _mcp_descriptor(row["descriptor"], row["descriptor_digest"]).model_dump(mode="json")
    return inspect_dlp(core, result).value


def mcp_registry_view(core, operator):
    with core.db.read_store() as c:
        c.begin_snapshot()
        require_capability(c, operator, "read")
        pins = [{key: row[key] for key in row.keys() if key != "tenant_id"} for row in c.run(Statement.MCP_PIN_LIST)]
        changes = [dict(row) for row in c.run(Statement.MCP_CHANGE_LIST)]
        return inspect_dlp(core, {"pins": pins, "changes": changes}).value


def mcp_change_details(core, operator, change_id):
    with core.db.read_store() as c:
        require_capability(c, operator, "read")
        return _mcp_change_view(core, _mcp_change(c, change_id))


def propose_mcp_pin(core, operator, data):
    if inspect_for_core(core, data.model_dump(mode="json")):
        raise SocError("SENSITIVE_METADATA_BLOCKED", 422)
    serialized = data.descriptor.canonical()
    descriptor_digest = fingerprint(data.descriptor.model_dump(mode="json"))
    _mcp_descriptor(serialized, descriptor_digest)
    alias = f"mcp.{data.server_id}.{data.descriptor.name}"
    with core.db.write_store() as c:
        require_capability(c, operator, "manage")
        subject = policy_subject(core, operator.operator_id)
        version, generation = _mcp_base(c, alias, data.expected_version)
        endpoint_digest, _ = _mcp_server(core, c, data.server_id, data.server_name, data.server_version)
        fields = {"alias": alias, "base_version": version or None, "base_generation": generation,
                  "server_id": data.server_id, "server_name": data.server_name, "server_version": data.server_version,
                  "endpoint_digest": endpoint_digest, "descriptor_digest": descriptor_digest,
                  "justification": data.justification}
        digest, change_id = _mcp_candidate_digest(fields), new_id()
        c.run(Statement.MCP_INSERT_CHANGE, (
            change_id, alias, version or None, generation, data.server_id, data.server_name, data.server_version,
            endpoint_digest, serialized, descriptor_digest, digest, data.justification, operator.operator_id, subject, now(),
        ))
        core.events.append(c, event_type="mcp.pin_proposed", source="mcp_registry", actor_type="operator",
            actor_id=operator.operator_id, details={"tool": alias, "change_id": change_id, "candidate_digest": digest})
        signals = injection_signals(data.descriptor.description)
        if signals:
            core.events.append(c, event_type="mcp.metadata_signal", source="mcp_registry", actor_type="service",
                details={"tool": alias, "change_id": change_id, "descriptor_digest": descriptor_digest, "signals": signals})
        return _mcp_change_view(core, _mcp_change(c, change_id))


def _verify_mcp_change(core, c, row, expected_digest):
    if (not hmac.compare_digest(row["candidate_digest"], expected_digest)
            or not hmac.compare_digest(_mcp_candidate_digest(row), expected_digest)):
        raise SocError("MCP_CANDIDATE_CHANGED", 409)
    _mcp_base(c, row["alias"], row["base_version"] or 0, row["base_generation"])
    _, existing = _mcp_server(core, c, row["server_id"], row["server_name"], row["server_version"], row["endpoint_digest"])
    descriptor = _mcp_descriptor(row["descriptor"], row["descriptor_digest"])
    if mcp_route(row["alias"]) != (row["server_id"], descriptor.name):
        raise SocError("MCP_CANDIDATE_CHANGED", 409)
    if inspect_for_core(core, [descriptor.model_dump(mode="json"), row["server_name"], row["server_version"], row["justification"]]):
        raise SocError("SENSITIVE_METADATA_BLOCKED", 422)
    return existing


def review_mcp_pin(core, operator, change_id, data):
    with core.db.write_store() as c:
        require_capability(c, operator, "review_policy")
        row = _mcp_change(c, change_id)
        if row["state"] != "draft":
            raise SocError("MCP_PIN_CHANGE_NOT_DRAFT", 409)
        reviewer = independent_reviewer(core, row, operator)
        _verify_mcp_change(core, c, row, data.candidate_digest)
        state = "reviewed" if data.verdict == "approve" else "rejected"
        c.run(Statement.MCP_REVIEW_CHANGE, (change_id, state, operator.operator_id, reviewer, now()))
        core.events.append(c, event_type="mcp.pin_reviewed" if state == "reviewed" else "mcp.pin_rejected",
            source="mcp_registry", actor_type="operator", actor_id=operator.operator_id,
            details={"tool": row["alias"], "change_id": change_id, "candidate_digest": data.candidate_digest})
        return _mcp_change_view(core, _mcp_change(c, change_id))


def publish_mcp_pin(core, operator, change_id, data):
    with core.db.write_store() as c:
        require_capability(c, operator, "manage")
        policy_subject(core, operator.operator_id)
        row = _mcp_change(c, change_id)
        if not has_independent_review(row):
            raise SocError("MCP_PIN_CHANGE_NOT_REVIEWED", 409)
        verify_review_actors(core, c, row)
        existing = _verify_mcp_change(core, c, row, data.candidate_digest)
        if not existing:
            c.run(Statement.MCP_INSERT_SERVER, (row["server_id"], row["server_name"], row["server_version"], row["endpoint_digest"]))
        previous = row["base_version"] or 0
        version = previous + 1
        c.run(Statement.MCP_INSERT_VERSION,
              (row["alias"], version, row["server_id"], row["descriptor"], row["descriptor_digest"], now()))
        affected = invalidate_unclaimed(c, row["alias"], previous) if previous else 0
        c.run(Statement.MCP_ACTIVATE_PIN, (row["alias"], version))
        c.run(Statement.MCP_PUBLISH_CHANGE, (change_id, operator.operator_id, version))
        core.events.append(c, event_type="mcp.pin_published", source="mcp_registry", actor_type="operator",
            actor_id=operator.operator_id, details={"tool": row["alias"], "server_id": row["server_id"], "change_id": change_id,
              "candidate_digest": data.candidate_digest, "descriptor_digest": row["descriptor_digest"], "tool_version": version,
              "reviewed_by": row["reviewed_by"], "justification": row["justification"], "invalidated_decisions": affected})
        return _mcp_change_view(core, _mcp_change(c, change_id))
