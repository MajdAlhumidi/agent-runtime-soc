"""Deterministic risk evidence and policy hooks over server-owned inputs."""
from dataclasses import dataclass

from .actions import mcp_route
from .provenance import external_egress
from .schemas import InventoryMetadata, PolicyManifest, RiskControls


TIERS = ("low", "medium", "high", "critical")
CONTAINMENT_LOOKBACK_SECONDS = 86_400
DEFAULT_CONTROLS = RiskControls()


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    tier: str
    score: int
    factors: tuple[tuple[str, int], ...]
    controls: RiskControls

    def evidence(self):
        return {"model_version": 1, "tier": self.tier, "score": self.score, "minimum_tier": self.controls.minimum_tier,
                "factors": [{"code": code, "points": points} for code, points in self.factors]}

    @property
    def elevated(self):
        return self.tier in {"high", "critical"}


def assess(manifest: PolicyManifest, metadata: InventoryMetadata, *, budget=0, observed_obo=False,
           sensitive=False, recent_containment=False) -> RiskAssessment:
    controls = manifest.risk_controls or DEFAULT_CONTROLS
    outbound = mcp = memory_write = privileged_write = False
    obo = 4 if observed_obo else 0
    for rule in manifest.rules:
        outbound |= any(external_egress(rule.kind, rule.name, target) for target in rule.targets)
        mcp |= rule.kind == "tool" and mcp_route(rule.name) is not None
        memory_write |= rule.kind == "memory" and rule.name in {"memory_write", "memory_delete"}
        privileged_write |= rule.kind == "tool" and rule.name == "discount_apply"
        if rule.delegated_scopes:
            obo = max(obo, 6 if set(rule.delegated_scopes) & {"catalogue.discount", "memory.write"} else 4)
    budget = max(budget, controls.budget_ceiling or 0)
    data = {"public": 0, "internal": 0, "confidential": 3, "restricted": 6}[metadata.data_sensitivity]
    factors = (
        ("outbound_egress", 5 if outbound else 0),
        ("data_classification", data),
        ("observed_sensitive_data", 2 if sensitive else 0),
        ("delegated_authority", obo),
        ("pinned_mcp_capability", 3 if mcp else 0),
        ("memory_mutation", 2 if memory_write else 0),
        ("privileged_write", 2 if privileged_write else 0),
        ("budget_ceiling", 4 if budget >= 100_000 else 2 if budget >= 10_000 else 0),
        ("recent_containment", 2 if recent_containment else 0),
    )
    factors = tuple((code, points) for code, points in factors if points)
    score = sum(points for _, points in factors)
    computed = sum(score >= threshold for threshold in (4, 7, 11))
    return RiskAssessment(TIERS[max(computed, TIERS.index(controls.minimum_tier))], score, factors, controls)


def requires_review(risk: RiskAssessment, *, production, kind, name, target):
    # A policy can tighten the production default. Increasing the cutoff cannot relax it.
    cutoff = TIERS.index(risk.controls.review_from) if risk.controls.review_from else len(TIERS)
    if production:
        cutoff = min(cutoff, TIERS.index("high"))
    sensitive_effect = (external_egress(kind, name, target)
                        or kind == "tool" and name == "discount_apply"
                        or kind == "memory" and name in {"memory_write", "memory_delete"})
    return sensitive_effect and TIERS.index(risk.tier) >= cutoff
