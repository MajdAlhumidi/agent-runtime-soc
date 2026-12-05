# V2 security control plane

**Scope:** the local, standalone Agent Runtime SOC. This is a defensive runtime control plane for supported adapters, not a network-wide security product or a general detector of malicious intent.

## The seven pillars translated into product controls

| Pillar | Implemented in V2 | Evidence in the console | Remaining boundary |
|---|---|---|---|
| Threat model | Trust-boundary inventory, per-agent coverage and residual risks | Declared vs. observed paths, linked event IDs | Uninstrumented code and direct external calls remain outside the SOC |
| Attack surface reduction | Explicit action/task/target policy, server-side budgets, exact human approval, credential expiry | Policy validation, denial and approval events | Arbitrary third-party adapters require explicit implementation |
| AI in the SOC | Role-restricted, evidence-only analyst with preflight audit | Source, cited event IDs, uncertainty | Unrecognized content and unsupported conclusions still require review |
| Identity and resilience | Local role capabilities, digest-only scoped keys, rotation, WAL, hash chain, copy verification | Identity registry, public actor IDs, integrity result | IdP/MFA, TLS deployment, encrypted storage and independent audit anchor |
| Machine-speed response | Owner-authorized budget-denial playbook, transactionally scoped to one session | Trigger, denied decision, executed response | Cannot cancel calls already dispatched outside the database |
| Secure defensive AI | Limited deterministic credential material guard, redacted metadata, agent-reported origin | Content-guard events, release status and provenance | No broad DLP, prompt-injection classification or full data-flow tracing |
| Dynamic governance | Versioned draft, exact digest review, independent credential, activation and rollback proposal | Review actor, candidate fingerprint, history and active version | An explicitly audited owner-direct compatibility path still exists |

## Trust boundaries and authority

Agent and operator bearer formats are independent. Agent keys authenticate the agent registry only. The operator bootstrap key is the local recovery owner; scoped `opk_` credentials authenticate against their own digest, role, expiry and revocation. Capability checks are enforced at the API and repeated within the transaction for mutations. The event stream rechecks the operator before each page. Public actor IDs, not credentials, identify new events. A rejected authentication has no attributed trusted identity. The application cannot establish that holders of two operator keys are two different humans.

Named session issuers are trusted provisioning services with an explicit agent allowlist. The API limits them to session issuance and scoped metadata reads. The issuance transaction rechecks revocation and agent scope. It serializes conversation lookup, lease replacement and audit writes. Conversation bindings are digests scoped to the registered agent. A frozen binding persists until a responder clears it, and a recorded operation ID cannot be dispatched under a fresh lease for the same conversation. Existing sessions without conversation bindings keep their original request ID scope.

Reusing an active conversation retains its session, expiration and consumed credits. A responder clears a freeze through the session state API or the dashboard. The same transaction records `SESSION_UNFROZEN`. On an expired conversation the state becomes `closed`, which permits the issuer to create a new lease. The full session ID lets the dashboard fetch an older record for response.

```mermaid
flowchart TD
    O["Operator credential"] --> I["Role capability check"]
    I --> V["Read-only evidence"]
    I --> M["Identity / governance mutation"]
    I --> R["Scoped response / approval"]
    M --> W["Transaction-time recheck"]
    R --> W
    W --> J["State + event + hash link"]
```

All input content and reported provenance are untrusted. The protected action is normalized against its explicit adapter schema. Recognized credential material is blocked before budget reservation or outbound inference/retained memory. A protected model response is inspected before release, and its session, credential and policy version are rechecked. The model has no permission to change policy, grant approvals or invoke administrative operations. A reported concern can contribute review evidence only.

## Lease-private memory

Memory addresses are bound to the tenant, authenticated agent, and lease.
Delegated leases add the issuer and user subject after validating a lease
proof. Reads check expiration in the storage transaction and register taint
before release. Writes commit encrypted attribution with their outcomes.
[Memory architecture and operations](memory-security.md)

## Circuit containment

The gateway checks scoped containment before charging or dispatching.
Immutable rules evaluate persisted window counters and a bounded per-agent
baseline. Trigger evidence and the transition share the authorization
transaction. Responders can inspect the state and record their reason when
lifting it. [Circuit breaker architecture and operations](circuit-breakers.md)

## Credential brokering

Phase 1.2 introduces an execution-only credential boundary for configured LLM requests, the optional analyst and the read-only store catalogue. The tool and model gateways require a committed claim and a current session before resolving a server-side reference. Named providers issue a scope- and audience-bound lease. The broker enforces expiry, and the gateway injects the credential only at the configured HTTPS destination. Provider details and values stay outside events and responses. The existing synthetic tools use their local fixture path. See [credential brokering](credential-brokering.md) and [network enforcement limits](../deploy/README.md#limits).

## Policy lifecycle

The candidate is validated against supported actions and configured model/memory adapters. A proposal stores the active base version and digest, the canonical candidate digest, and the author credential. Review requires a distinct credential with `review_policy`. Activation requires `manage` and rechecks the exact candidate, independent review, supported adapters and active base. The existing policy version is never overwritten. A rollback copies a prior valid manifest to a new candidate and ultimately creates a new monotonic version. Pending approvals remain bound to their original policy version. A budget freeze authorization also becomes ineffective after a policy revision.

```mermaid
stateDiagram-v2
    [*] --> Draft
    Draft --> Reviewed: Exact independent review
    Draft --> Rejected: Reviewer rejection
    Reviewed --> Activated: Owner rechecks base and digest
    Draft --> Stale: Active base changes
    Reviewed --> Stale: Active base changes
    Activated --> [*]
    Rejected --> [*]
    Stale --> [*]
```

A draft or review becomes stale when its base is superseded. In production the author and reviewer must have separate host-enrolled subjects. The audited compatibility direct-update route is restricted to local mode. New production agents start with default deny until the first reviewed policy is published. [Policy publication and upgrade](parameter-policy.md#production-and-local-operation)

Immutable versions provide the policy reference on each bound authorization decision. Cached validators check the normalized action before the core commits a claim. Tool quotas use a tenant-scoped counter and prior claims in the same transaction. YAML and JSON previews take read-only snapshots and use bounded, sanitized historical evidence. [Parameter policy architecture and limits](parameter-policy.md)

## Candidate policy shadowing

An owner selects an exact draft for one agent. For the first eligible durable decision on a normalized request, the security core records the effective decision and the candidate's deterministic rule result in the same transaction. The effective policy alone authorizes dispatch, budget charges, approvals, and containment. A shadow journal write failure follows the existing fail-closed path. Reports aggregate bounded windows from the local tenant's journal and preserve the candidate change ID as the historical version.

Promotion of a candidate digest with shadow history requires the normal independent review and an audited reason. Selection history binds that requirement to the digest across pause and redrafting. See the [shadow operator guide](shadow-policy.md) for reporting semantics, limits, and migration recovery.

## Inventory and risk tiers

Migration `0015` links the tenant inventory to the active immutable policy and encrypts ownership, environment, and classification. The core checks lifecycle, version agreement, and server-derived risk in the lease and claim transactions. The score combines the effective policy with bounded containment evidence and server-recorded observations. Production activation of elevated agents requires ownership and independent review. Unmanaged activity is recorded for triage, and candidate tier controls produce evidence through the existing Shadow Mode event. [Inventory contracts and limits](agent-inventory.md)

## MCP tool trust

The registry binds a reviewed upstream identity and endpoint to immutable tool descriptors. The gateway probes live metadata before discovery and invocation, then rechecks the active pin in the claim transaction. Descriptor and policy versions both bind approvals. Quarantine records durable evidence and invalidates pending decisions. Released tool results enter the taint tracker as untrusted external output. [MCP registry workflow and limits](mcp-registry.md)

## Scoped containment

The only automatic response is **freeze the precise session of a confirmed core budget denial**. Its default is manual review; an owner must configure it for one agent and the active policy version. The core creates and audits a denied decision, checks the current response authorization, freezes the still-active matching session, and writes the linked response record and event in one transaction. A repeated request cannot dispatch or register the same containment again. The detector links this recorded response to the incident; it does not choose or perform a response. Risk, confidence and response authorization remain independent.

```mermaid
sequenceDiagram
    participant A as Agent
    participant C as Policy core
    participant D as SQLite
    participant S as SOC journal
    A->>C: Protected request
    C->>D: Check scoped budget and policy
    D-->>C: Budget denial
    C->>S: Record DENY
    alt Explicit current playbook
        C->>D: Freeze exact active session
        C->>S: Record linked response
    else Manual review
        Note over C,S: No containment action
    end
    C->>D: Commit changes and audit together
    C-->>A: DENY
```

## Integrity and recovery

The new `audit_integrity` and `audit_checkpoint` tables hash the stored event envelope and serialized payload into a local chain. Event append, link and head advance are one transaction. The newest record is checked before append; startup and explicit verification scan the entire chain. Verification uses a consistent SQLite snapshot. A detected full-scan inconsistency latches off protected writes, and `/health` reports `status: degraded`. Read-only diagnosis may remain available. A startup against inconsistent history fails closed.

An additive V1-to-V2 migration records the highest existing sequence as the baseline. Old payloads are preserved; historic actor IDs are not invented. Keep a pre-upgrade backup, stop old writers before migration, and do not mix V1 and V2 writers. A verified backup uses SQLite's online backup API and checks the copy's database structure, foreign keys and journal chain. It never overwrites an existing destination and does not restore or upload automatically. The local chain head remains under administrator trust. Migration `0011` encrypts the registered fields in SQLite and its backups. See the [encryption and recovery design](encryption-at-rest.md).

Phase 1.0 adds a repository and forward-only migrations for the single server-owned tenant. The existing audit format and operator and agent API shapes are preserved. Follow the [storage upgrade and recovery guide](storage-migrations.md) when upgrading an existing volume.

Phase 2.7a adds a verified end-user grant and resource-specific authority to supported tool claims. Migration `0012` stores protected lease and decision bindings so renewal, revocation, and approvals use the same subject boundary. [Delegated identity](on-behalf-of-identity.md)

## Operational data contracts

The existing version-1 API/event contracts remain compatible: `SecurityEvent.actor_id`, `ToolOutcome.release_status`, and `RuntimeObservation.content_origin` are additive fields. `ToolOutcome.status` records the observed operation result; `release_status` records permission to return data and does not prove delivery. A model can finish successfully while the gateway withholds output. Pre-dispatch denials have no execution outcome. Previously recorded V1 outcomes and events remain readable. The optional NDJSON exporter allowlists actor IDs and non-sensitive status metadata in addition to its earlier fields.

## Production prerequisites

This release is independently runnable with SQLite and offline fixtures. Before a real customer deployment: set up an authorized production identity provider with MFA, tenant boundaries, TLS and service account controls; separate wrapping-key custody from encrypted backups; independently anchor/retain audit records; validate each actual connector and provider; and assess detection and content-guard performance on approved, representative datasets. No real external provider, SIEM collector or container deployment is established by the local fixture results.
