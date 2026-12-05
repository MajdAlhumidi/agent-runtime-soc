# Agent inventory and risk tiering

The **Inventory** view shows registered agents, accountable ownership, effective
capabilities, risk factors, observed delegated usage, and active containment.
Authorization uses the tenant from the server's storage context and the policy
version linked to the agent. Agent headers, arguments, SDK observations, and
egress reports cannot change ownership, lifecycle, policy, or risk settings.

## Enrollment and lifecycle

An owner can supply `inventory` when registering an agent, or update metadata
after registration. Use stable operator or team directory references for
`owner_ref` and `team_ref`. Environment is an inventory label. Production gates
use the host's deployment mode. Data sensitivity is an accountable owner's
classification and contributes alongside verified runtime evidence.

| Operation | Authority |
| --- | --- |
| `GET /admin/agent-inventory` | Console readers. `after` and `limit` page by agent ID. The page includes up to 50 recent unmanaged activity signals. |
| `PATCH /admin/agent-inventory/{agent_id}` | Owner. Supply the current `expected_revision` and `metadata`, `lifecycle`, or both. When supplied, `metadata` replaces the metadata object. |
| `POST /admin/agent-inventory/signals` | Owner. Supply a 32-character lowercase hexadecimal `observation_ref` and `signal` of `unmanaged_llm_egress` or `profile_mismatch`. Use a stable opaque correlation reference from an approved sensor. |

For example, an inventory update can supply the following body.

```json
{
  "expected_revision": 1,
  "metadata": {
    "owner_ref": "inventory-owner",
    "team_ref": "platform-operations",
    "environment": "production",
    "data_sensitivity": "restricted"
  }
}
```

Suspension closes active leases and blocks credential use and renewal. Release
of a freeze on a suspended or retired agent closes the lease. Existing
conversation freezes retain their normal responder release requirement.
Reactivation permits fresh leases after the applicable risk gates pass.
Retirement is terminal. The revision check rejects stale inventory edits.

## Scoring and policy controls

Risk model v1 adds the applicable points once per factor. Tiers are `low`
at 0–3, `medium` at 4–6, `high` at 7–10, and `critical` at 11 or more.

| Factor | Points |
| --- | --- |
| Outbound LLM or tool egress in the effective policy | 5 |
| Owner-classified confidential or restricted data | 3 or 6 |
| Server-observed sensitive data or sensitive provenance | 2 |
| Declared or observed on-behalf-of access | 4 for read or observed delegation, 6 for declared mutation scopes |
| Declared tool route through the pinned MCP gateway | 3 |
| Memory write or delete | 2 |
| Discount mutation | 2 |
| Highest issued lease budget or policy ceiling | 2 at 10,000 units, 4 at 100,000 |
| Circuit breaker triggered for the agent in the past 24 hours | 2 |

Capabilities come from the active immutable policy. The existing MCP registry
still gates identity, pinning, and runtime descriptor verification. Scores retain
declared exposure while an MCP tool is quarantined. Lease budget and observed
OBO/sensitive flags retain their high-water values to prevent apparent risk
reduction when a lease rotates. Unknown or incomplete inventory is shown as
unavailable. The gateway denies its use.

Optional top-level `risk_controls` in a policy supplies `minimum_tier`,
`review_from`, and `budget_ceiling`. A floor can increase a tier. A ceiling
applies to lease issuance and existing leases under the effective version.
Production defaults require single-use review for outbound operations, memory
mutation, and discount mutation at `high` or above. `review_from` can tighten
that default. In local mode these action gates are opt-in via the manifest.
Existing governance still restricts production policy publication to an
independent author and reviewer with enrolled subjects. Production high and
critical tiers additionally require an owner or team and a reviewed policy
version for lease issuance and dispatch. An initially elevated registration is
staged suspended. Assign ownership, publish a reviewed policy, then activate.

Inventory checks, tier-driven review, budget, approval consumption, and
authorization evidence use one claim transaction. Dispatch and replay recheck
live posture. Decisions record the risk model version, effective policy version,
tier, and factor codes. Shadow policy evaluates the same observed context and
records projected tier and guardrails when they differ or apply. Shadow
evaluation has evidence-only access. A historical policy dry run reports
unavailable context for explicit tier controls when it cannot faithfully
reconstruct the inventory snapshot.

## Shadow-agent signals

Unknown agent credentials, missing inventory, divergent policy links, and
unknown authorized lease targets produce durable `inventory.shadow_signal`
records. Ambiguous gateway attempts are grouped by reason, source, tenant, and
one-minute window. Known agent drift also carries the verified agent ID. Signals
include only bounded reason codes and opaque references. Operator-submitted
egress reports contribute to triage and grant zero execution authority.

## Upgrade, verification, and rollback

Migration `0015` derives inventory from registered agents, policy versions, and
historical lease budgets and grants. Ownership and environment remain unknown
until attested. A historical agent with a missing active policy link is recorded
as suspended and cannot lease or dispatch. Existing high and critical production
agents need ownership and a fresh reviewed publication. The new metadata column
uses the Phase 2.6 AES-256-GCM registry, authenticated projection, and ciphertext
write guards. Metadata is returned only in the authorized inventory view.
The journal and its exports contain factor codes and opaque linkage.

Take an online WAL backup and retain its wrapping keys before upgrading. In an
isolated restore, compare journal head and event count with `verify_audit.py`,
inspect inventory and ciphertext, rotate a copy of the wrapping and data keys,
and repeat verification. Canonical v1 serialization and frozen fixtures keep
their existing bytes. To roll back the runtime, stop the writer and restore the
pre-`0015` snapshot with its corresponding keys. Reconcile changes committed
after that snapshot separately. [Storage migrations and recovery](storage-migrations.md)

The claim path uses indexed tenant/agent lookups and bounds policy evaluation to
64 rules. `python scripts/benchmark_gateway.py --strict --inventory` exercises
an encrypted inventory with explicit controls. Add `--shadow` for candidate
tier review. The strict p95 ceiling remains 65 ms.

## Limits

- Agents whose traffic stays outside the gateway and SDK require externally
  collected network or egress evidence. The ingest endpoint accepts bounded
  reports and performs no discovery or attribution on its own.
- Scores describe configured capabilities and server-observed posture. Semantic
  intent and completeness of deployment declarations remain outside the model.
- Ownership references rely on the enrolling operator and their directory.
  Pre-upgrade ownership and historical sensitive-data observations require
  operator review. Production is enforced from the service configuration.
- Lifecycle changes stop future claims and suppress newly unauthorized results.
  An external side effect already in flight can complete.
