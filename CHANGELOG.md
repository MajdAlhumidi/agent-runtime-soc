# Changelog

## Phase 2.8 — Agent inventory and risk tiering

- Add authoritative tenant inventory, encrypted ownership metadata, lifecycle gates, and unmanaged-agent triage in migration `0015`.
- Score capabilities and observations deterministically, enforce versioned tier controls and production review, and expose candidate risk in Shadow Mode.
- Add the Inventory console view and verification for registration drift, reviewed activation, lease rollover, and encrypted WAL restore. [Agent inventory guide](docs/agent-inventory.md)

## Unreleased

### Phase 2.7c circuit breakers

- Add immutable policy rules for repeated operations, spend velocity, and per-agent behavioral drift.
- Apply scoped throttles and freezes with transactional audit evidence. Require responder or owner justification for breaker release and show scope, trigger, and cooldown in the console.
- Add encrypted counters and containment state in migration `0014`, plus enabled-path benchmarks and WAL recovery verification. [Circuit breaker guide](docs/circuit-breakers.md)

### Phase 2.7b memory security

- Bind memory to the tenant and session lease and require a lease proof for delegated access. Derive write provenance at the gateway and commit read taint before releasing values.
- Add bounded read-time expiry, revision-checked refresh and delete, and attributable poisoning signals for triage. Extend the Runtime SDK to use the same endpoints.
- Encrypt memory attribution in migration `0013` and verify key rotation, encrypted WAL recovery, and the canonical v1 audit chain. Add a strict delegated-memory benchmark. [Memory security](docs/memory-security.md)

### Phase 2.7a on-behalf-of identity

- Bind end-user grants to trusted issuers and conversation leases. Apply the intersection of agent, user, and resource scopes before claims, with subject binding on single-use approvals and attenuated handoffs.
- Carry verified delegation into the catalogue broker and Shadow Mode. Recheck expiration and revocation before dispatch and release.
- Encrypt delegation records and decision bindings in migration `0012`. Document verified WAL recovery and operator controls. [On-behalf-of identity](docs/on-behalf-of-identity.md)

### Phase 2.6 encryption at rest

- Encrypt every registered SQLite sensitive column with versioned AES-256-GCM envelopes and wrapped tenant keys. Add a pluggable KMS interface, local key custody and a bounded data-key cache.
- Backfill populated databases in migration `0011` and preserve indexed equality and tenant constraints. Verify the frozen canonical audit chain before and after migration and rotation.
- Add retryable KEK rewrap and data-key rotation, raw SQLite encryption checks and verified encrypted WAL restore. See the [encryption and recovery runbook](docs/encryption-at-rest.md).

### Phase 2.5 MCP registry and descriptor pinning

- Require reviewed, tenant-scoped upstream MCP server identities and immutable SHA-256 tool pins. Bind the live descriptor version to MCP decisions and single-use approvals.
- Quarantine descriptor drift and invalidate unclaimed decisions atomically. Releasing a pin requires review, a justification, and a new version.
- Add bounded MCP metadata and output handling, signal-only injection evidence, external-tool provenance, console visibility, and verified WAL recovery in migration `0010`. See the [MCP registry guide](docs/mcp-registry.md).

### Phase 2.4 parameter policy and policy-as-code

- Validate canonical tool arguments with bounded JSON Schema, URL rules, Rust regex, and atomic per-tool quota enforcement across conversation leases.
- Add YAML and JSON previews and reviewed publication and rollback to the API, CLI and console. Require host-enrolled independent subjects in production and audit attempted direct updates.
- Protect immutable policy versions and verify counter recovery with migration `0009`. Add strict parameter-policy benchmarks with and without Shadow. See the [parameter policy guide](docs/parameter-policy.md).

### Phase 2.3 sequence policies

- Add versioned ordered and count predicates with bounded history, transactional enforcement, and continuity across conversation leases.
- Bind approvals to matching evidence and evaluate candidate sequences against the same snapshot. Show predicates in governance diffs.
- Add covering history index migration `0008`, a verified WAL restore test, and full-window strict benchmarks in both live and Shadow modes. See the [sequence policy guide](docs/sequence-policy.md).

### Phase 2.2 provenance and taint

- Record server-derived provenance for protected input, output, memory, and SDK ingestion. Preserve conversation taint across lease renewal in migration `0007`.
- Add deterministic taint conditions and outbound trifecta denial or approval. Bind reviews to the taint snapshot and include it in policy Shadow evidence.
- Show taint in operator session and review views. Verify populated WAL restores and preserve historical canonical audit digests. See the [provenance guide](docs/provenance.md).

### Phase 2.1 data loss prevention

- Added bounded local recognition and masking of credentials, payment cards, IBANs, email addresses, and phone numbers across protected inputs, outputs, and evidence views.
- Added a versioned tenant DLP policy, owner controls, and approval binding for sanitized input in additive migration `0006`.
- Preserved historical audit digests and extended redaction to journal and export views. See the [DLP operator guide](docs/dlp.md).

### Phase 1.4 local audit integrity

- Added canonical version `1` and explicit chain metadata with additive SQLite migration `0005`. Historical rows keep their digests and remain verifiable.
- Added a read-only CLI and improved API detection of the first inconsistent sequence, including missing v1 rows.
- Added frozen canonical fixtures, direct SQLite damage tests, audit rollback coverage and mixed-version WAL restore verification. See the [journal operator guide](docs/audit-integrity.md).

### Phase 1.3 offline control evaluation

- Added a hand-structured, versioned corpus for policy enforcement, data protection, authorization, replay and hard-benign workflows.
- Run through isolated FastAPI fixtures with network calls blocked, separate advisory detector signals and side-effect assertions for denied and held operations.
- Added per-category confusion matrices, Wilson intervals, latency evidence and the CI recall and false-positive rate gate. The prior review fixture remains a separate series.

### Phase 1.2 credential brokering and egress isolation

- Added tenant-scoped reference storage in migration `0004`, environment and file lease providers, and a Vault adapter boundary.
- Wired scoped execution leases into the model, optional analyst, and read-only store catalogue through HTTP and MCP.
- Added credential-canary coverage for response bodies, transport diagnostics, audit data, exports and fail-closed dispatch.
- Added Docker Compose, nftables and Kubernetes reference topologies. See [broker setup](docs/credential-brokering.md) and [egress limits](deploy/README.md#limits).

### Phase 1.1 candidate policy shadowing

- Added owner-controlled candidate shadowing with audited deterministic
  evaluations alongside the effective policy.
- Added bounded shadow reports by policy, tool, or agent, with JSON and CSV
  exports and operator access checks.
- Added reviewed promotion with an audit reason for previously shadowed
  policy digests, with additive SQLite migration `0003`.
- Documented the [operator workflow, API and recovery](docs/shadow-policy.md).

### Phase 1.0 storage foundations

- Added transaction-scoped SQLite repositories and a fixed, server-owned
  default tenant. Domain primary, unique and foreign keys carry tenant scope.
- Added atomic migrations `0001` and `0002` with row and checksum
  verification, historical audit continuity, and verified backup recovery.
- Added a sensitive column registry and tests for duplicate retries,
  budget races, commit faults, lease rollover and upgraded backup restores.
- Added same-runner gateway p95 regression checks and strict nightly and
  pre-release benchmarks using the candidate container image.
- Documented the [upgrade and recovery procedure](docs/storage-migrations.md).
