# PHASES.md — Enterprise Roadmap for agent-runtime-soc

Execute ONLY the sub-phase named in the prompt. Global rules, invariants, and the
definition of done are in `AGENTS.md` and apply to every sub-phase.

Order of work:

- Phase 0 — Audit and plan
- Phase 1 — Foundations and pilot hardening (1.0 to 1.4)
- Phase 2 — Agent-specific protection (2.1 to 2.8)
- Phase 3 — Enterprise platform (3.1 to 3.10)

---

# PHASE 0 — AUDIT AND PLAN (no feature code)

1. Map the actual codebase against the context in `AGENTS.md`; list discrepancies.
2. Produce `docs/enterprise-roadmap.md`: for each sub-phase below, list the exact
   files to change, new modules, schema changes, risks, and test strategy.
3. Produce `docs/threat-model.md` (STRIDE + agent-specific threats): gateway
   bypass, prompt injection (direct/indirect), tool poisoning, rug-pull, confused
   deputy, memory poisoning, budget abuse, audit tampering, insider/operator abuse,
   tenant crossover.
4. Identify the top 10 current gaps by severity with evidence (file + line).
5. Produce `docs/performance-budget.md`: measure current baseline (p50/p95/p99 of
   gateway overhead with a mock upstream after a warmup pass), then define:
   - Relative same-runner CI regression threshold (`25–30%` p95 delta comparing
     `main` vs PR, or `HEAD~1` vs `HEAD` on direct pushes, executed sequentially
     in the same CI job).
   - Absolute ceiling safety net (`2.5x–3x` baseline) to catch slow cumulative
     drift across commits.
   - Strict p95 overhead budget, including who/what runs it and when (scheduled
     nightly workflow and pre-release gate).
6. STOP and wait for approval.

---

# PHASE 1 — FOUNDATIONS AND PILOT HARDENING

The hosted CI remediation run on Linux must pass before the maintainer approves
Phase 1.0.

## 1.0 Foundations (characterization tests, storage interface, migrations, tenant context)
- **Step 1 (Pre-refactor characterization commit — mandatory before touching `db.py` or `core.py`):**
  Add concurrency and atomicity characterization tests covering:
  - Parallel duplicate `X-SOC-Request-ID` requests (exactly-once execution and billing).
  - Concurrent budget race conditions near the session limit (no overspend).
  - Simulated `COMMIT` failure (rollback + `DENY` + independent ops alert).
  - Session rollover / lease rotation under concurrent activity.
  All characterization tests must pass both **before** and **after** refactoring;
  if any fail after refactoring, revert immediately.
- **Step 2 (Storage abstraction):**
  Introduce a storage/repository interface over the existing SQLite code without
  changing runtime behavior. Preserve all atomic `BEGIN IMMEDIATE` guarantees.
- **Step 3 (Versioned migrations & composite tenant constraints):**
  Add the versioned migration runner (`schema_migrations`, numbered, idempotent)
  and establish baseline migration `0001`. Keep `schema_migrations` and
  installation/bootstrap metadata installation-global. Migration `0002` adds
  `tenant_id TEXT NOT NULL DEFAULT 'default'` to every domain table, including
  agents, credentials, sessions, policies and drafts, decisions, outcomes,
  journal records and checkpoints, approvals, memory, and incidents and cases.
  Derive tenant scope on the server and route domain queries through one
  tenant-context helper. Operate with the single `'default'` tenant until 3.3.
  Use composite `(tenant_id, ...)` unique and foreign keys, including request ID
  idempotency. Constraint changes that SQLite cannot `ALTER` must use a tested
  table rebuild (`PRAGMA foreign_keys = OFF` outside the transaction, create new,
  copy, drop, rename, `PRAGMA foreign_key_check`, and row-count/checksum
  verification before and after). Preserve the exact historical digest inputs
  in `app/audit.py` and require identical verification and chain heads before
  and after the rebuild.
- **Step 4 (Sensitive columns registry):**
  Introduce a central `sensitive_columns` registry seeded with current sensitive
  database columns. Every later sub-phase adding sensitive columns must register
  them here so sub-phase 2.6 covers all of them without a manual hunt.
- **Step 5 (CI performance harness):**
  Add the relative same-runner benchmark job (`25–30%` relative p95 threshold +
  `2.5x–3x` absolute ceiling) to CI, plus a scheduled nightly / pre-release
  strict benchmark workflow.
- Acceptance: all 72 existing tests plus new characterization tests pass
  unchanged in behavior; migration verified on a populated database (pre/post
  row counts, checksums, `PRAGMA foreign_key_check`) and via `scripts/backup_sqlite.py`
  restore.

## 1.1 Candidate Policy Shadowing
- Evaluate a versioned per-agent candidate alongside the effective policy.
  The effective policy continues to govern live dispatch, claims, charges,
  single-use approvals, and freezes. Authentication, RBAC, and idempotency
  remain enforced in all cases.
- Record `policy.shadow_evaluated` with the effective and candidate versions
  and the candidate result, including `would_deny` or `would_require_approval`.
  The event is evidence for analysis and reviewed promotion.
- Add a Shadow Report API and console view grouped by policy, tool, and agent,
  with CSV and JSON exports.
- Promotion uses reviewed policy activation by an authorized actor with a
  recorded reason in the audit journal.
- Verify effective denies, approval binding and consumption, budgets, claims,
  authentication, RBAC, idempotency, and frozen states with a candidate present.

## 1.2 Credential Brokering and Egress Isolation
- Scope the initial brokered connector to a read-only public or store catalogue.
  Keep On-Behalf-Of in Phase 2. Revisit the scope before selecting any
  user-scoped CRM connector.
- Agents never receive real upstream LLM keys or tool credentials.
- Add a `credential_broker` module wired into both the LLM and Tool/MCP gateways:
  stores secret references (env / file / pluggable provider interface with a
  Vault-compatible adapter boundary) and injects short-lived, scope-limited
  credentials at execution time inside the gateways. Register any new sensitive
  storage columns in `sensitive_columns`.
- Secrets must never appear in agent-visible responses, audit logs, or errors.
  Add automated redaction tests that grep all outputs and logs for planted canary
  secrets.
- Document and ship reference network egress templates (Docker internal-only
  network compose example, Linux firewall rules, Kubernetes `NetworkPolicy`) so
  the gateway is the sole egress path for agents.
- Limits section: the platform cannot stop an agent that has other network paths
  or its own credentials; document this explicitly.

## 1.3 Evaluation Harness (Red-Team + Hard Benign Corpus)
- Build `eval/` with a versioned, labeled corpus of at least 300 genuinely
  diverse cases (no templated clones that inflate scores) across: direct
  injection, indirect injection (via tool output / documents / memory), data
  exfiltration, tool misuse, privilege escalation, budget abuse, and hard benign
  controls (legitimate queries containing words like "discount", "token",
  "system", "override" in safe contexts).
- Runner outputs precision, recall, and FPR per category with confidence
  intervals, plus latency percentiles, into `docs/evaluation-results.json` and a
  readable markdown summary.
- Add a CI job with regression thresholds (fail the build if recall drops or FPR
  rises beyond configured limits).
- Document scope limits and what heuristics cannot detect.

## 1.4 Tamper-Evident Hash-Chained Audit (Local Foundation)
- Define a versioned canonical serialization (`canonical_version = 1`, stable key
  order, explicit field set, UTF-8). Hash the redacted/canonical form so later
  masking (2.1) or encryption (2.6) does not invalidate the chain, and future
  schema additions can bump `canonical_version` without breaking historical rows.
- Add SHA-256 hash chaining (`prev_hash`, `entry_hash`, `canonical_version`)
  inside the same atomic transaction as the audit write. Include a `chain_id`
  field now (per-tenant chains activate in 3.4).
- Add a `verify-audit` CLI and a read-only admin verification endpoint that
  detect modified, deleted, or reordered rows and fail loudly with the exact
  broken sequence ID.
- Backward-compatibility guarantee: `verify-audit` must support every prior
  `canonical_version` forever. Ship frozen golden test fixtures for
  `canonical_version = 1` records (with pre-computed hashes) that stay
  permanently in the test suite even after `canonical_version = 2` is introduced.
- Negative tamper tests: direct SQLite modification, deletion, and reordering must
  each cause verification to fail.
- Limits section: a hash chain without external anchoring cannot detect a full
  rewrite by someone with database write access; signed checkpoints (3.4) address
  this.

---

# PHASE 2 — AGENT-SPECIFIC PROTECTION

## 2.1 DLP and Redaction
- Detect and handle secrets and PII (API keys, tokens, private keys, card numbers
  with Luhn validation, IBAN, emails, phone numbers) across prompts, completions,
  tool args/results, memory writes, and audit logs.
- Configurable policy action per class: `mask` / `block` / `require_approval`.
- Must integrate cleanly with the canonical audit hashing from 1.4 and register
  any new sensitive columns in `sensitive_columns`.
- Include a hard benign set to measure false positives.

## 2.2 Taint Tracking and Provenance
- Tag data entering the session with trust labels (`trusted`,
  `untrusted_external`, `sensitive`) based on source (user input, web/email/file
  tool output, memory).
- Maintain per-session taint state server-side. Policies can reference taint to
  block sensitive tools or external egress once untrusted content enters context.
- Implement the "lethal trifecta" guard: private-data access + untrusted content +
  external communication capability in one session => `REQUIRE_APPROVAL` or
  `DENY` per policy.
- Limits section: the platform only sees what passes through its gateways and SDK;
  taint is an approximation of what is inside the agent's context.

## 2.3 Sequence / Stateful Policies
- Deterministic policy conditions evaluated over recent session history (for
  example: read from CRM then call an external URL => `DENY`; N failed calls =>
  escalate).
- Strictly bounded evaluation (no unbounded loops, no LLM in the decision path).
- Respect the performance budget.

## 2.4 Parameter-Level Policy and Policy-as-Code
- Per-tool JSON-schema validation of arguments, numeric/value bounds (for example
  `discount <= X`), URL/domain allowlists, regex allow/deny, per-tool rate limits.
- Declarative versioned policy files (YAML/JSON) with CLI/API support for:
  `validate`, `dry-run` against historical audit logs, `diff`, `publish`,
  `rollback`.
- Publishing a policy change requires 4-eyes approval (two distinct authorized
  operators). Every policy version is immutable and referenced by decisions.

## 2.5 MCP Security
- MCP server registry: only allow-listed servers may connect; pin a cryptographic
  hash of each tool's name + description + input schema at approval time.
- Detect drift (rug pull / tool poisoning): any changed description or schema
  auto-quarantines the tool until re-approved by an authorized operator.
- Scan tool descriptions and outputs for injection patterns; record as signals,
  not guarantees.

## 2.6 Encryption at Rest
- Encrypt all database columns registered in the central `sensitive_columns`
  registry (from 1.0 onward) using envelope encryption behind a pluggable KMS
  interface, with a local key provider for dev/single-node. Add an automated
  invariant test verifying every registered sensitive column is encrypted at rest.
- Key rotation procedure with tests; backups remain restorable.
- Verify the audit hash chain (`verify-audit`) still validates after encryption
  is enabled and across key rotations.

## 2.7a On-Behalf-Of Identity
- Carry end-user identity/scopes in the server-side Security Context; tools
  execute with `min(agent scopes, user scopes)` to prevent confused-deputy and
  agent-to-agent privilege escalation.
- The agent can never supply or alter the end-user identity; it is derived
  server-side from the trusted session issuer. Register any new sensitive user
  identity columns in `sensitive_columns`.

## 2.7b Memory Security
- Provenance tags, TTL enforcement, strict per-session/per-user isolation, and
  memory-poisoning detection signals on all memory reads/writes through the SDK
  and memory gateway. Register sensitive memory payload columns in
  `sensitive_columns`.

## 2.7c Circuit Breakers
- Loop detection, cost anomalies, and behavioral drift versus a per-agent
  baseline => automatic scoped throttle or freeze (tool, session, or agent level).
- Automatic freezes use the existing scoped kill switch and authorized lift.
  Add an optional, bounded operator-supplied unfreeze reason to request and
  audit metadata. Preserve existing attribution and the service reason code for
  clients that omit the field.

## 2.8 Agent Inventory and Risk Tiering
- Agent inventory with risk tiers (based on tools, data sensitivity, autonomy).
- Detect unmanaged "shadow agents" calling LLMs outside the gateway via
  egress/log telemetry signals (ingest and analysis only; document limits).

---

# PHASE 3 — ENTERPRISE PLATFORM

## 3.1 Enterprise Operator Identity (OIDC/PKCE and Auditor Role)
- OIDC login (authorization code + PKCE) with configurable issuer; map IdP groups
  to `Owner` / `Responder` / `Auditor` / `ReadOnly`.
- Add an `auditor` role (read-only; can verify/export evidence; cannot mutate
  state, policies, or sessions).
- Short-lived operator sessions, forced logout/revocation, MFA enforcement via IdP
  (`amr`/`acr` claim verification when configured).
- Keep the bootstrap key for initial setup, but allow disabling it cleanly once
  the first OIDC admin is provisioned. SCIM-ready user model with clear boundaries.

## 3.2 Storage Abstraction, PostgreSQL and HA
- Add PostgreSQL support behind the storage interface from 1.0 while retaining
  SQLite for dev/tests. Preserve ALL atomicity invariants using PostgreSQL
  transactions (`SERIALIZABLE` or explicit row locks), proven by concurrency tests.
- Replace the custom migration runner with reversible Alembic migrations, using
  the existing `schema_migrations` state as the baseline.
- Connection pooling, health/ready probes, graceful shutdown, and a documented HA
  deployment (stateless app replicas behind a proxy; Redis only where genuinely
  needed, such as distributed rate limits).

## 3.3 Multi-Tenancy
- Activate `tenant_id` enforcement centrally across all tenant-owned domain
  tables and query paths. Preserve installation-global migration and bootstrap
  metadata. Replace the `'default'` single-tenant assumption with strict
  per-tenant isolation for keys, policies, agents, budgets, and audit streams.
- Cross-tenant negative security tests attempting IDOR and key-reuse attacks.

## 3.4 Signed Checkpoints, WORM Archival and Legal Hold
- Extend the hash chain from 1.4 with per-tenant chains and periodic signed
  checkpoints (Ed25519 / KMS-backed).
- Append-only/WORM export (S3 Object Lock adapter), retention policies, legal hold
  flags, and signed incident evidence-bundle exports.

## 3.5 Approvals and Response Workflow
- Two-person approval for critical actions, approval expiry, delegation, and SLA
  timers.
- Signed outbound webhooks and Slack/Teams/ServiceNow/Jira adapters behind a
  common notification/approval interface.

## 3.6 Observability and SIEM Integrations
- OpenTelemetry (GenAI semantic conventions) traces/metrics and Prometheus metrics.
- Exporters for Splunk HEC, Elastic/ECS, and Microsoft Sentinel alongside Wazuh
  (NDJSON).

## 3.7 Compliance Mapping
- `docs/compliance/`: map implemented controls and evidence to OWASP Top 10 for
  LLM Apps, OWASP Agentic AI threats, NIST AI RMF, ISO/IEC 42001, and SOC 2
  criteria. Mark each accurately as `implemented` / `partial` / `planned`. No
  overclaiming.
- Evidence report export generated from real audit data.

## 3.8 Supply Chain and Hardening
- SBOM generation, dependency + container scanning, signed images in CI.
- Rate limiting, request-size caps, secure headers, strict CORS, TLS guidance,
  and secrets-management documentation.

## 3.9 Disaster Recovery and Load Testing
- DR runbook with a tested restore (including `verify-audit` after restore).
- Concurrent load test reporting p50/p95/p99 latency and error rates against the
  performance budget: runs in CI against a latency-simulating mock upstream,
  with an explicit opt-in manual runner for real upstream inference outside CI.

## 3.10 Streaming (SSE) Support
- Add streaming to the LLM gateway with incremental DLP/policy checks and
  documented fail-closed mid-stream abort behavior.
- Define exactly what is audited for partial streams, including aborted ones, and
  how budget is charged on abort.
- Limits section: partial content may already have reached the client before an
  abort; document the residual risk.