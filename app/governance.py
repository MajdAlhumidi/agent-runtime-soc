"""Versioned draft, independent review, and exact activation of local policies."""
from functools import lru_cache
import hmac
from pydantic import ValidationError
from .actions import STORE_CATALOG_LOOKUP, TOOL_MODELS
from .errors import SocError
from .guardrails import inspect_for_core
from .identity import CAPABILITIES, require_capability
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
        if rule.kind == "tool" and rule.name not in TOOL_MODELS:
            invalid.add("UNSUPPORTED_TOOL")
        if rule.parameter_policy is not None and rule.parameter_policy.destination is not None and rule.name != STORE_CATALOG_LOOKUP:
            invalid.add("POLICY_DESTINATION_UNSUPPORTED")
        if rule.kind == "tool" and rule.name == STORE_CATALOG_LOOKUP and not core.settings.catalogue_url:
            invalid.add("CATALOGUE_NOT_CONFIGURED")
        if rule.kind == "llm" and (rule.name != "chat_completions" or not set(rule.targets) <= supported_models):
            invalid.add("MODEL_NOT_CONFIGURED")
        if rule.kind == "memory" and (rule.name not in {"memory_read", "memory_write"} or set(rule.targets) != {"demo_memory"}):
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


def _base(c, agent_id, version, digest=None):
    row = current_policy(c, agent_id)
    manifest_from_row(row)
    if row["version"] != version or (digest is not None and row["digest"] != digest):
        raise SocError("POLICY_BASE_CHANGED", 409)
    return row


def rule_diff(base, candidate):
    before = {(r.kind,r.name):r.model_dump(mode="json") for r in base.rules}
    after = {(r.kind,r.name):r.model_dump(mode="json") for r in candidate.rules}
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
        reviewer = policy_subject(core, operator.operator_id)
        author = policy_subject(core, row["created_by"])
        if core.settings.production and row["author_subject"] != author:
            raise SocError("POLICY_REVIEW_ACTOR_CHANGED", 409)
        if row["created_by"] == operator.operator_id or (author is not None and reviewer == author):
            raise SocError("INDEPENDENT_REVIEW_REQUIRED", 409)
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
        if (row["state"] != "reviewed" or not row["reviewed_by"] or row["reviewed_by"] == row["created_by"]
                or (row["author_subject"] is not None and row["reviewer_subject"] == row["author_subject"])):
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
        c.run(Statement.SET_POLICY_VERSION, (next_version, row["agent_id"]))
        c.run(Statement.ACTIVATE_POLICY_CHANGE,
                  (operator.operator_id, now(), next_version, change_id))
        c.run(Statement.STOP_SHADOW_FOR_AGENT, (now(), row["agent_id"]))
        details = {"change_id": change_id, "candidate_digest": row["candidate_digest"],
                   "reviewed_by": row["reviewed_by"], "previous_version": base["version"],
                   "source_version": row["source_version"]}
        if data.reason is not None:
            details["reason"] = data.reason
        core.events.append(c, event_type="policy.activated", source="governance", actor_type="operator", actor_id=operator.operator_id,
            agent_id=row["agent_id"], policy_version=next_version, details=details)
        return change_view(core, c, c.run(Statement.POLICY_CHANGE_BY_ID, (change_id,)).fetchone(), next_version)
