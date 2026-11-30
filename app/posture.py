"""Evidence-backed posture inventory for the seven defensive pillars.

Configuration, observed activity, enforcement scope, and residual exposure
are intentionally separate. No percentage of real-world attacks is implied.
"""
import json
from .audit import checkpoint, journal_tail_matches
from .errors import SocError
from .governance import inspect_manifest, manifest_from_row
from .identity import require_capability
from .response import policy_view
from .security import now


PATHS = (
    ("llm", "LLM gateway", "llm_proxy", "llm.outcome", "preventive"),
    ("tools", "Protected tool gateway (HTTP / MCP)", "mcp_stdio", "tool.outcome", "preventive"),
    ("memory", "Protected memory adapter", "runtime_sdk", "memory.outcome", "preventive"),
    ("runtime", "Runtime SDK reports", "runtime_sdk", "runtime.observation", "observation_only"),
)


def build_posture(core, operator):
    captured = now()
    with core.db.read() as c:
        c.execute("BEGIN")
        require_capability(c, operator, "read")
        event_stats = {row["event_type"]: dict(row) for row in c.execute(
            """SELECT j.event_type,s.total,j.event_id FROM
                (SELECT event_type,COUNT(*) AS total,MAX(seq) AS last_seq FROM events GROUP BY event_type) s
                JOIN events j ON j.seq=s.last_seq""")}
        paths = {(row["agent_id"],row["event_type"]):dict(row) for row in c.execute(
            """SELECT j.agent_id,j.event_type,s.total,j.event_id FROM
               (SELECT agent_id,event_type,COUNT(*) AS total,MAX(seq) AS last_seq FROM events
                WHERE agent_id IS NOT NULL AND event_type IN ('llm.outcome','tool.outcome','memory.outcome','runtime.observation')
                GROUP BY agent_id,event_type) s JOIN events j ON j.seq=s.last_seq""")}

        def count(*types):
            return sum(event_stats.get(t, {}).get("total", 0) for t in types)

        def evidence(*types):
            return [event_stats[t]["event_id"] for t in types if t in event_stats]

        inventory = []
        for agent in c.execute("SELECT * FROM agents ORDER BY created_at DESC").fetchall():
            agent_id = agent["agent_id"]
            declared = json.loads(agent["integrations"])
            policy_row = c.execute("SELECT * FROM policies WHERE agent_id=? AND version=?", (agent_id, agent["policy_version"])).fetchone()
            try:
                if policy_row is None:
                    raise SocError("INVALID_POLICY", 409)
                manifest = manifest_from_row(policy_row)
                inspection = {**inspect_manifest(core, manifest), "integrity":"consistent"}
            except SocError:
                inspection = {"integrity":"invalid","supported":False,"rule_count":0,"errors":["INVALID_POLICY"],"warnings":[]}
            cred = c.execute("""SELECT COUNT(*) AS total,
                COALESCE(SUM(CASE WHEN revoked_at IS NULL AND expires_at>? THEN 1 ELSE 0 END),0) AS active,
                COALESCE(SUM(CASE WHEN revoked_at IS NULL AND expires_at>? AND expires_at<=? THEN 1 ELSE 0 END),0) AS expiring,
                COALESCE(SUM(CASE WHEN revoked_at IS NOT NULL THEN 1 ELSE 0 END),0) AS revoked,
                COALESCE(SUM(CASE WHEN revoked_at IS NULL AND expires_at<=? THEN 1 ELSE 0 END),0) AS expired
                FROM credentials WHERE agent_id=?""", (captured,captured,captured+86400,captured,agent_id)).fetchone()
            sessions = c.execute("""SELECT COUNT(*) AS total,
                COALESCE(SUM(CASE WHEN status='active' AND expires_at>? THEN 1 ELSE 0 END),0) AS active,
                COALESCE(SUM(CASE WHEN status='frozen' AND expires_at>? THEN 1 ELSE 0 END),0) AS frozen
                FROM sessions WHERE agent_id=?""", (captured,captured,agent_id)).fetchone()
            coverage = []
            for path_id, title, integration, event_type, enforcement in PATHS:
                observed = paths.get((agent_id,event_type), {})
                coverage.append({"id":path_id,"title":title,"integration":integration,"declared":integration in declared,
                    "enforcement":enforcement,"observed_count":observed.get("total",0),"last_event_id":observed.get("event_id"),
                    "status":"observed" if observed else "configured" if integration in declared else "not_observed"})
            inventory.append({"agent_id":agent_id,"name":agent["name"],"framework":agent["framework"],"status":agent["status"],
                "policy_version":agent["policy_version"],"policy_digest":policy_row["digest"] if policy_row else None,
                "policy":inspection,"credentials":dict(cred),"sessions":dict(sessions),"coverage":coverage,
                "response_policy":policy_view(c,agent_id,agent["policy_version"])})

        audit_state = checkpoint(c)
        journal = {"status":"checkpoint_consistent" if not core.db.integrity_fault.is_set() and journal_tail_matches(c) else "needs_attention",
            "event_count":sum(item["total"] for item in event_stats.values()),
            "baseline_seq":audit_state["baseline_seq"] if audit_state else None,
            "last_seq":audit_state["last_seq"] if audit_state else None,
            "scope":"local_unanchored", "full_verification":"on_demand_and_startup", "writes_blocked":core.db.integrity_fault.is_set()}
        changes = dict(c.execute("""SELECT
            COALESCE(SUM(CASE WHEN p.state='draft' AND p.base_version=a.policy_version THEN 1 ELSE 0 END),0) AS drafts,
            COALESCE(SUM(CASE WHEN p.state='reviewed' AND p.base_version=a.policy_version THEN 1 ELSE 0 END),0) AS reviewed,
            COALESCE(SUM(CASE WHEN p.state IN ('draft','reviewed') AND p.base_version!=a.policy_version THEN 1 ELSE 0 END),0) AS stale,
            COALESCE(SUM(CASE WHEN p.state='activated' THEN 1 ELSE 0 END),0) AS activated
            FROM policy_changes p JOIN agents a USING(agent_id)""").fetchone())
        changes["direct_updates"] = count("policy.updated")
        responses = [dict(row) for row in c.execute("SELECT * FROM response_actions ORDER BY executed_at DESC LIMIT 50")]
        operator_count = c.execute("SELECT COUNT(*) FROM operator_credentials WHERE revoked_at IS NULL AND expires_at>?", (captured,)).fetchone()[0]
        observed_agents = sum(any(p["observed_count"] and p["enforcement"]=="preventive" for p in a["coverage"]) for a in inventory)
        weak_policies = sum(not a["policy"]["supported"] or bool(a["policy"]["warnings"]) for a in inventory)
        no_credentials = sum(a["status"]=="active" and a["credentials"]["active"]==0 for a in inventory)
        enabled = sum(a["response_policy"]["effective_mode"]=="freeze_on_budget_exhaustion" for a in inventory)
        stale_response = sum(a["response_policy"]["status"]=="needs_reauthorization" for a in inventory)
        summary = {"registered_agents":len(inventory),"agents_with_gateway_evidence":observed_agents,
            "active_sessions":sum(a["sessions"]["active"] for a in inventory),"frozen_sessions":sum(a["sessions"]["frozen"] for a in inventory),
            "active_operator_credentials":operator_count,"active_agent_credentials":sum(a["credentials"]["active"] for a in inventory),
            "expiring_agent_credentials":sum(a["credentials"]["expiring"] for a in inventory),
            "content_blocks":count("data.guard_blocked"),"executed_responses":count("response.executed"),"enabled_response_policies":enabled}

        def control(number,title,status,detail,next_step,types):
            return {"number":number,"title":title,"status":status,"detail":detail,"next_step":next_step,"evidence_ids":evidence(*types)}

        controls = [
            control(1,"Threat model and trust boundaries","observed" if observed_agents else "configured",
                f"{observed_agents} of {len(inventory)} registered agents have protected-adapter evidence. Runtime reports are not independent verification.",
                "Review the coverage inventory and residual risks; instrument missing paths before claiming protection.",("agent.registered","runtime.observation","tool.outcome","llm.outcome","memory.outcome")),
            control(2,"Attack surface reduction","needs_attention" if weak_policies else "observed" if count("policy.decision") else "configured",
                f"Default-deny, explicit actions and targets, bounded budgets. {weak_policies} current policies have unsupported rules or approval warnings.",
                "Use versioned policy review to remove unnecessary actions; uninstrumented tools remain outside enforcement.",("policy.decision","approval.granted")),
            control(3,"Cautious AI in the SOC","observed" if count("analyst.summary_requested") else "configured",
                "The analyst is read-only, cites stored evidence and states uncertainty. External inference is " + ("configured opt-in." if core.settings.enable_external_analyst else "disabled."),
                "Keep uncertain signals in human review; do not delegate containment decisions to a model.",("analyst.summary_requested",)),
            control(4,"Identity and resilience","needs_attention" if no_credentials or journal["status"]=="needs_attention" else "observed" if count("credential.issued","operator.credential_issued") else "configured",
                f"{operator_count} active scoped operator credentials; {no_credentials} active agents lack a usable credential. Journal checkpoint: {journal['status']}.",
                "Rotate expiring credentials, verify and back up the local journal; add production IdP/MFA and separate storage controls.",("credential.issued","credential.rotated","operator.credential_issued","credential.revoked","auth.rejected")),
            control(5,"Machine-speed defensive response","needs_attention" if stale_response else "observed" if count("response.executed","session.state_changed") else "configured",
                f"{enabled} agents have an explicit budget-denial playbook; {stale_response} require policy reauthorization. {count('response.executed')} recorded automatic containments.",
                "Keep automation scoped to the affected session. Other signals open a review, not an automatic response.",("response.policy_updated","response.executed","session.state_changed")),
            control(6,"Secure the defensive AI and data","observed" if count("data.guard_blocked") else "configured",
                f"{count('data.guard_blocked')} credential-category blocks at protected data boundaries. Raw model and memory content is not added to new audit events.",
                "Treat retrieved inputs as untrusted. The local guard is limited to recognized credential material, not general DLP or prompt-injection detection.",("data.guard_blocked","runtime.observation","llm.outcome","memory.outcome")),
            control(7,"Dynamic governance","needs_attention" if changes["stale"] else "observed" if changes["activated"] else "configured",
                f"{changes['drafts']} drafts, {changes['reviewed']} reviewed changes, {changes['activated']} activated through review, {changes['direct_updates']} owner-direct updates.",
                "Review an exact digest with another operator credential; activate or propose a rollback as a new version.",("policy.draft_created","policy.reviewed","policy.activated","policy.updated")),
        ]
        risks = [
            {"id":"R-01","exposure":"Operations outside the protected adapters","disposition":"residual","control":"Coverage inventory; agent-reported SDK is observation only."},
            {"id":"R-02","exposure":"Credential or policy misuse","disposition":"attention" if no_credentials or weak_policies else "controlled_in_scope","control":"Role capabilities, expiry, rotation, explicit policy and exact approval."},
            {"id":"R-03","exposure":"Sensitive model or memory content","disposition":"partial","control":"Recognized credential-category guard and session-scoped memory; no broad content classification."},
            {"id":"R-04","exposure":"Excess resource consumption","disposition":"controlled_in_scope","control":"Server-owned credit budget; optional preauthorized session freeze; credits are not provider bills."},
            {"id":"R-05","exposure":"Local storage or audit failure","disposition":"attention" if journal["status"]=="needs_attention" else "partial","control":"Atomic journal and local hash chain; no independent anchor or encrypted database."},
            {"id":"R-06","exposure":"Unverified AI analysis or uncertain outcomes","disposition":"controlled_in_scope","control":"Evidence-only analyst, explicit uncertainty, manual review for uncertain signals."},
            {"id":"R-07","exposure":"Unreviewed policy revisions","disposition":"attention" if changes["stale"] or changes["direct_updates"] else "partial","control":"Staged review and monotonic rollback; owner-direct compatibility path is separately audited."},
        ]
        return {"generated_at":captured,"scope":"local_protected_adapters","summary":summary,"controls":controls,
            "agents":inventory,"journal":journal,"governance":changes,"responses":responses,"risks":risks,
            "limitations":["Observed events do not prove all agent traffic uses the gateway.",
                "Tool outcomes establish adapter activity, not which transport originated the request.",
                "Scoped operator keys are local RBAC, not enterprise SSO/MFA or proof of separate human identities.",
                "Local journal verification is not an independently anchored audit guarantee.",
                "External provider, Wazuh, and Docker deployment require separate verification."]}
