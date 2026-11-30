"""Versioned draft, independent review, and exact activation of local policies."""
import hmac
from pydantic import ValidationError
from .actions import TOOL_MODELS
from .errors import SocError
from .guardrails import inspect_for_core
from .identity import require_capability
from .schemas import PolicyManifest
from .security import canonical_json, fingerprint, new_id, now


def manifest_from_row(row, manifest_field="manifest", digest_field="digest"):
    try:
        manifest = PolicyManifest.model_validate_json(row[manifest_field])
        if not hmac.compare_digest(fingerprint(manifest.model_dump(mode="json")), row[digest_field]):
            raise ValueError("digest mismatch")
    except (ValidationError, TypeError, ValueError):
        raise SocError("INVALID_POLICY", 409) from None
    return manifest


def inspect_manifest(core, manifest):
    """Report supported adapter coverage without attempting any operation."""
    invalid, warnings = set(), set()
    supported_models = {"soc-fixture-sales"}
    if core.settings.enable_external_llm:
        supported_models.add(core.settings.upstream_model)
    for rule in manifest.rules:
        if rule.kind == "tool" and rule.name not in TOOL_MODELS:
            invalid.add("UNSUPPORTED_TOOL")
        if rule.kind == "llm" and (rule.name != "chat_completions" or not set(rule.targets) <= supported_models):
            invalid.add("MODEL_NOT_CONFIGURED")
        if rule.kind == "memory" and (rule.name not in {"memory_read", "memory_write"} or set(rule.targets) != {"demo_memory"}):
            invalid.add("UNSUPPORTED_MEMORY_ADAPTER")
        if rule.require_approval and rule.kind != "tool":
            invalid.add("APPROVAL_MODE_UNSUPPORTED")
        if rule.kind == "tool" and rule.name == "discount_apply" and not rule.require_approval:
            warnings.add("DISCOUNT_WITHOUT_HUMAN_APPROVAL")
    return {"supported": not invalid, "errors": sorted(invalid), "warnings": sorted(warnings),
            "rule_count": len(manifest.rules)}


def current_policy(c, agent_id):
    row = c.execute("""SELECT p.* FROM agents a JOIN policies p ON a.agent_id=p.agent_id AND a.policy_version=p.version
                       WHERE a.agent_id=? AND a.status='active'""", (agent_id,)).fetchone()
    if not row:
        raise SocError("AGENT_NOT_FOUND", 404)
    return row


def require_supported(core, manifest):
    if inspect_for_core(core, manifest.model_dump(mode="json")):
        raise SocError("SENSITIVE_METADATA_BLOCKED", 422)
    if not inspect_manifest(core, manifest)["supported"]:
        raise SocError("POLICY_CONTAINS_UNSUPPORTED_RULES", 422)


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


def change_view(core, c, row, active_version):
    manifest = manifest_from_row(row, "candidate_manifest", "candidate_digest")
    base = c.execute("SELECT * FROM policies WHERE agent_id=? AND version=?", (row["agent_id"],row["base_version"])).fetchone()
    try:
        if base is None or base["digest"] != row["base_digest"]:
            raise SocError("INVALID_POLICY",409)
        diff = rule_diff(manifest_from_row(base), manifest)
    except SocError:
        diff = None
    return {**{key: row[key] for key in row.keys() if key != "candidate_manifest"},
            "policy": manifest.model_dump(mode="json"), "validation": inspect_manifest(core, manifest),
            "rule_diff": diff,
            "stale": row["state"] in {"draft", "reviewed"} and row["base_version"] != active_version}


def policy_history(core, operator, agent_id):
    with core.db.read() as c:
        c.execute("BEGIN")
        require_capability(c, operator, "read")
        active = current_policy(c, agent_id)["version"]
        rows = c.execute("SELECT * FROM policies WHERE agent_id=? ORDER BY version DESC LIMIT 100", (agent_id,)).fetchall()
        versions = []
        for row in rows:
            try:
                manifest = manifest_from_row(row)
                versions.append({"version":row["version"], "digest":row["digest"], "created_at":row["created_at"],
                                 "policy":manifest.model_dump(mode="json"), "validation":inspect_manifest(core, manifest)})
            except SocError:
                versions.append({"version":row["version"], "digest":row["digest"], "created_at":row["created_at"],
                                 "policy":None, "validation":{"supported":False,"errors":["INVALID_POLICY"],"warnings":[],"rule_count":0}})
        changes = c.execute("SELECT * FROM policy_changes WHERE agent_id=? ORDER BY created_at DESC LIMIT 100", (agent_id,)).fetchall()
        return {"agent_id":agent_id, "active_version":active, "versions":versions,
                "changes":[change_view(core, c, row, active) for row in changes]}


def create_draft(core, operator, agent_id, data, *, rollback=False):
    with core.db.write() as c:
        require_capability(c, operator, "manage")
        base = _base(c, agent_id, data.expected_version)
        source_version = None
        if rollback:
            source_version = data.source_version
            old = c.execute("SELECT * FROM policies WHERE agent_id=? AND version=?", (agent_id, source_version)).fetchone()
            if not old or source_version >= base["version"]:
                raise SocError("ROLLBACK_VERSION_NOT_AVAILABLE", 409)
            manifest = manifest_from_row(old)
        else:
            manifest = data.policy
        require_supported(core, manifest)
        canonical = manifest.model_dump(mode="json")
        digest = fingerprint(canonical)
        change_id = new_id()
        c.execute("""INSERT INTO policy_changes(change_id,agent_id,base_version,base_digest,candidate_manifest,
                     candidate_digest,source_version,state,created_by,created_at) VALUES(?,?,?,?,?,?,?,'draft',?,?)""",
                  (change_id, agent_id, base["version"], base["digest"], canonical_json(canonical), digest, source_version,
                   operator.operator_id, now()))
        core.events.append(c, event_type="policy.draft_created", source="governance", actor_type="operator",
            actor_id=operator.operator_id, agent_id=agent_id, policy_version=base["version"],
            details={"change_id":change_id, "candidate_digest":digest, "source_version":source_version})
        return change_view(core, c, c.execute("SELECT * FROM policy_changes WHERE change_id=?", (change_id,)).fetchone(), base["version"])


def _change(c, change_id, digest):
    row = c.execute("SELECT * FROM policy_changes WHERE change_id=?", (change_id,)).fetchone()
    if not row:
        raise SocError("POLICY_CHANGE_NOT_FOUND", 404)
    if not hmac.compare_digest(row["candidate_digest"], digest):
        raise SocError("POLICY_CANDIDATE_CHANGED", 409)
    return row


def review_draft(core, operator, change_id, data):
    with core.db.write() as c:
        require_capability(c, operator, "review_policy")
        row = _change(c, change_id, data.candidate_digest)
        if row["state"] != "draft":
            raise SocError("POLICY_CHANGE_NOT_DRAFT", 409)
        if row["created_by"] == operator.operator_id:
            raise SocError("INDEPENDENT_REVIEW_REQUIRED", 409)
        _base(c, row["agent_id"], row["base_version"], row["base_digest"])
        manifest = manifest_from_row(row, "candidate_manifest", "candidate_digest")
        if data.verdict == "approve":
            require_supported(core, manifest)
        state = "reviewed" if data.verdict == "approve" else "rejected"
        c.execute("UPDATE policy_changes SET state=?,reviewed_by=?,reviewed_at=? WHERE change_id=?",
                  (state, operator.operator_id, now(), change_id))
        core.events.append(c, event_type="policy.reviewed" if state == "reviewed" else "policy.rejected",
            source="governance", actor_type="operator", actor_id=operator.operator_id, agent_id=row["agent_id"],
            policy_version=row["base_version"], details={"change_id":change_id, "candidate_digest":data.candidate_digest, "verdict":data.verdict})
        return change_view(core, c, c.execute("SELECT * FROM policy_changes WHERE change_id=?", (change_id,)).fetchone(), row["base_version"])


def activate_draft(core, operator, change_id, data):
    with core.db.write() as c:
        require_capability(c, operator, "manage")
        row = _change(c, change_id, data.candidate_digest)
        if (row["state"] != "reviewed" or not row["reviewed_by"] or row["reviewed_by"] == row["created_by"]):
            raise SocError("POLICY_CHANGE_NOT_REVIEWED", 409)
        base = _base(c, row["agent_id"], row["base_version"], row["base_digest"])
        manifest = manifest_from_row(row, "candidate_manifest", "candidate_digest")
        require_supported(core, manifest)
        next_version = base["version"] + 1
        c.execute("INSERT INTO policies VALUES(?,?,?,?,?)", (row["agent_id"], next_version,
                  canonical_json(manifest.model_dump(mode="json")), row["candidate_digest"], now()))
        c.execute("UPDATE agents SET policy_version=? WHERE agent_id=?", (next_version, row["agent_id"]))
        c.execute("UPDATE policy_changes SET state='activated',activated_by=?,activated_at=?,activated_version=? WHERE change_id=?",
                  (operator.operator_id, now(), next_version, change_id))
        core.events.append(c, event_type="policy.activated", source="governance", actor_type="operator", actor_id=operator.operator_id,
            agent_id=row["agent_id"], policy_version=next_version, details={"change_id":change_id, "candidate_digest":row["candidate_digest"],
            "reviewed_by":row["reviewed_by"], "previous_version":base["version"], "source_version":row["source_version"]})
        return change_view(core, c, c.execute("SELECT * FROM policy_changes WHERE change_id=?", (change_id,)).fetchone(), next_version)
