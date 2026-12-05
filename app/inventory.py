"""Authoritative, tenant-scoped inventory and bounded SOC triage evidence."""
import json
from dataclasses import dataclass

from pydantic import ValidationError

from .actions import mcp_route
from .errors import SocError
from .guardrails import inspect_for_core
from .identity import require_capability
from .risk_tiering import CONTAINMENT_LOOKBACK_SECONDS, assess
from .schemas import InventoryMetadata
from .security import canonical_json, fingerprint, now
from .storage.statements import Statement


DRIFT_REASONS = frozenset({"AGENT_INVENTORY_MISSING", "AGENT_PROFILE_DRIFT"})
LEASE_SIGNAL_REASONS = DRIFT_REASONS | {"AGENT_NOT_FOUND"}
SIGNAL_BUCKET_SECONDS = 60


def identity_denial(row):
    if row is None:
        return "AGENT_NOT_FOUND"
    if row["lifecycle"] is None:
        return "AGENT_INVENTORY_MISSING"
    if row["policy_version"] != row["effective_version"] or not row["policy_exists"]:
        return "AGENT_PROFILE_DRIFT"
    if row["lifecycle"] != "active":
        return {"suspended": "AGENT_SUSPENDED", "retired": "AGENT_RETIRED"}[row["lifecycle"]]
    if row["status"] != "active":
        return "AGENT_PROFILE_DRIFT"
    return None


@dataclass(frozen=True, slots=True)
class InventoryContext:
    row: object
    metadata: InventoryMetadata

    @classmethod
    def from_row(cls, row):
        try:
            metadata = InventoryMetadata.model_validate_json(row["metadata"]) if row["metadata"] else InventoryMetadata()
        except (ValidationError, TypeError, ValueError):
            raise SocError("AGENT_PROFILE_DRIFT", 403) from None
        return cls(row, metadata)

    def assess(self, manifest, *, budget=0, delegated=False, sensitive=False):
        return assess(manifest, self.metadata, budget=max(budget, self.row["largest_budget"]),
                      observed_obo=delegated or bool(self.row["observed_obo"]),
                      sensitive=sensitive or bool(self.row["observed_sensitive"]),
                      recent_containment=bool(self.row["recent_containment"]))

    def denial(self, risk, *, production, budget=0, prospective=False):
        if risk.controls.budget_ceiling is not None and budget > risk.controls.budget_ceiling:
            return "RISK_BUDGET_CEILING"
        if production and risk.elevated:
            if not (self.metadata.owner_ref or self.metadata.team_ref):
                return "RISK_OWNER_REQUIRED"
            if not prospective and self.row["reviewed_policy_version"] != self.row["policy_version"]:
                return "RISK_REVIEW_REQUIRED"
        return None


def snapshot(repository, agent_id, captured):
    return repository.run(Statement.INVENTORY_SNAPSHOT, (agent_id, captured - CONTAINMENT_LOOKBACK_SECONDS)).fetchone()


def context_for(repository, agent_id, captured):
    row = snapshot(repository, agent_id, captured)
    reason = identity_denial(row)
    if reason is not None:
        raise SocError(reason, 404 if reason == "AGENT_NOT_FOUND" else 403)
    return InventoryContext.from_row(row)


def enroll(core, repository, agent_id, metadata, manifest):
    if not core.db.agent_inventory:
        if core.settings.production:
            raise SocError("INVENTORY_STORE_REQUIRED", 503)
        return
    # Preserve the distinction between backfilled unknown environments and new registration.
    default_environment = "production" if core.settings.production else "development"
    metadata = metadata or InventoryMetadata(environment=default_environment)
    lifecycle = "suspended" if core.settings.production and assess(manifest, metadata).elevated else "active"
    repository.run(Statement.INVENTORY_INSERT,
                   (agent_id, 1, canonical_json(metadata.model_dump(mode="json")), lifecycle))


def link_policy(core, repository, agent_id, base, version, manifest, *, reviewed):
    if not core.db.agent_inventory:
        if core.settings.production:
            raise SocError("INVENTORY_STORE_REQUIRED", 503)
        return None
    row = snapshot(repository, agent_id, now())
    reason = identity_denial(row)
    if reason not in {None, "AGENT_SUSPENDED"}:
        raise SocError(reason, 409)
    context = InventoryContext.from_row(row)
    risk = context.assess(manifest)
    denial = context.denial(risk, production=core.settings.production, prospective=reviewed)
    if denial:
        raise SocError(denial, 403)
    reviewed_version = version if reviewed and core.settings.production else None
    updated = repository.run(Statement.INVENTORY_LINK_POLICY, (agent_id, version, reviewed_version, base)).rowcount
    if updated != 1:
        raise SocError("AGENT_PROFILE_DRIFT", 409)
    return risk


def record_signal(core, repository, reason, channel, *, agent_id=None, operator=None, observation_ref=None):
    # Aggregate ambiguous attempts without retaining untrusted credentials, request IDs or subject hints.
    context = fingerprint([reason, channel, agent_id, observation_ref,
                           int(now() // SIGNAL_BUCKET_SECONDS) if observation_ref is None else None])
    dedup = f"inventory:{context}"
    return core.events.append(repository, event_type="inventory.shadow_signal", source="agent_inventory",
        actor_type="operator" if operator is not None else "service" if agent_id else "unauthenticated",
        actor_id=operator.operator_id if operator is not None else None, agent_id=agent_id,
        reason_code=reason, decision="DENY" if observation_ref is None else None, dedup_key=dedup,
        details={"channel": channel, "deployment_mode": core.settings.deployment_mode})


def ingest_signal(core, operator, data):
    with core.db.write_store() as repository:
        require_capability(repository, operator, "manage")
        return {"event_id": record_signal(core, repository, data.signal.upper(), "operator_egress_report",
                                          operator=operator, observation_ref=data.observation_ref)}


def list_inventory(core, operator, after, limit):
    from .governance import manifest_from_row

    with core.db.read_store() as repository:
        require_capability(repository, operator, "read")
        if not core.db.agent_inventory:
            raise SocError("INVENTORY_STORE_REQUIRED", 503)
        captured = now()
        rows = repository.run(Statement.INVENTORY_LIST, (after, captured - CONTAINMENT_LOOKBACK_SECONDS,
                                                         captured, limit + 1)).fetchall()
        items = []
        for row in rows[:limit]:
            reason = identity_denial(row)
            item = {"agent_id": row["agent_id"], "name": row["name"], "framework": row["framework"],
                    "integrations": json.loads(row["integrations"]), "policy_version": row["effective_version"],
                    "revision": row["revision"], "lifecycle": row["lifecycle"],
                    "circuit_breaker_active": bool(row["breaker_active"]), "frozen_session": bool(row["frozen_session"])}
            if reason not in LEASE_SIGNAL_REASONS:
                try:
                    context = InventoryContext.from_row(row)
                    manifest = manifest_from_row(row)
                except SocError:
                    reason = "AGENT_PROFILE_DRIFT"
                else:
                    risk = context.assess(manifest)
                    routes = {route[0] for rule in manifest.rules if rule.kind == "tool"
                              and (route := mcp_route(rule.name)) is not None}
                    reason = reason or context.denial(risk, production=core.settings.production)
                    item.update(metadata=context.metadata.model_dump(mode="json"), risk=risk.evidence(),
                                capabilities=sorted({f"{rule.kind}:{rule.name}" for rule in manifest.rules}),
                                mcp_servers=sorted(routes), observed_obo=bool(row["observed_obo"]),
                                largest_budget=row["largest_budget"],
                                reviewed_policy=row["reviewed_policy_version"] == row["policy_version"])
            items.append({**item, "gate_reason": reason})
        signals = repository.run(Statement.INVENTORY_SIGNALS, (50,)).fetchall()
        return {"agents": items, "next_after": items[-1]["agent_id"] if len(rows) > limit else None,
                "signals": [core.events.view(row) for row in signals]}


def update_inventory(core, operator, agent_id, data):
    from .governance import current_policy, manifest_from_row

    if data.metadata is not None and inspect_for_core(core, data.metadata.model_dump(mode="json")):
        raise SocError("SENSITIVE_METADATA_BLOCKED", 422)
    with core.db.write_store() as repository:
        require_capability(repository, operator, "manage")
        if not core.db.agent_inventory:
            raise SocError("INVENTORY_STORE_REQUIRED", 503)
        row = snapshot(repository, agent_id, now())
        reason = identity_denial(row)
        if reason in LEASE_SIGNAL_REASONS or reason == "AGENT_RETIRED":
            raise SocError(reason, 404 if reason == "AGENT_NOT_FOUND" else 409)
        if row["revision"] != data.expected_revision:
            raise SocError("INVENTORY_REVISION_CHANGED", 409)
        lifecycle = data.lifecycle or row["lifecycle"]
        before = InventoryContext.from_row(row)
        metadata = data.metadata or before.metadata
        manifest = manifest_from_row(current_policy(repository, agent_id))
        context = InventoryContext(row, metadata)
        risk = context.assess(manifest)
        if data.lifecycle == "active":
            denial = context.denial(risk, production=core.settings.production)
            if denial is not None:
                raise SocError(denial, 403)
        repository.run(Statement.INVENTORY_UPDATE, (agent_id, canonical_json(metadata.model_dump(mode="json")),
                                                    lifecycle, data.expected_revision))
        closed = 0
        if lifecycle != "active":
            closed = repository.run(Statement.INVENTORY_CLOSE_LEASES, (agent_id,)).rowcount
        core.events.append(repository, event_type="inventory.updated", source="agent_inventory", actor_type="operator",
            actor_id=operator.operator_id, agent_id=agent_id, policy_version=row["policy_version"],
            details={"lifecycle": lifecycle, "revision": data.expected_revision + 1, "closed_leases": closed,
                     "ownership_changed": (before.metadata.owner_ref, before.metadata.team_ref)
                         != (metadata.owner_ref, metadata.team_ref), "risk": risk.evidence()})
    return {"agent_id": agent_id, "revision": data.expected_revision + 1, "lifecycle": lifecycle, "risk": risk.evidence()}
