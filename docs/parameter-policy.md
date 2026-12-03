# Parameter policy and reviewed publication

A tool rule can restrict the same normalized arguments the gateway fingerprints for approval and dispatches after commit. Put a versioned JSON or YAML manifest in source control and review its canonical digest before publication. File `schema_version: 1` identifies the format. The server assigns a separate monotonic policy version per agent when it publishes a manifest. JSON and YAML with the same parsed manifest produce the same digest.

## Policy file

The file below permits an approved sales discount of at most 10 percent for one SKU, with at most two committed attempts per five-minute bucket.

```yaml
schema_version: 1
rules:
  - kind: tool
    name: discount_apply
    tasks: [sales]
    targets: [SKU-100]
    cost_units: 3
    require_approval: true
    parameter_policy:
      argument_schema:
        type: object
        required: [sku, percentage]
        additionalProperties: false
        properties:
          sku: {type: string}
          percentage: {type: integer, minimum: 1, maximum: 10}
      regex:
        sku:
          allow: ['^SKU-[0-9]{3}$']
          deny: ['^SKU-999$']
      rate_limit: {max_calls: 2, window_seconds: 300}
```

| Field | Enforcement |
| --- | --- |
| `argument_schema` | Draft 2020-12 structural subset for an object. Supports `type`, `properties`, `required`, boolean `additionalProperties`, `items`, numeric and exclusive bounds, `enum`, `const`, and bounds on properties, string length and item count. External references and unknown keywords are rejected. |
| `urls` | Map of canonical string argument names to URL policies. A missing or non-string argument fails the condition. |
| `regex` | Map of argument names to lists of allow and deny patterns. A supplied allow list requires any one match. A deny match vetoes the call. Patterns search the string. Anchor a pattern to constrain the whole value. |
| `destination` | URL policy for the server-configured endpoint of `store_catalog_lookup`. The tool still accepts only a SKU. See the [credential broker guide](credential-brokering.md). |
| `rate_limit` | One limit per tool rule. `max_calls` is 1 through 10,000 and `window_seconds` is 1 through 86,400. |

A URL policy needs `hosts`, a list of exact ASCII DNS names. HTTPS and its default port are the defaults. An operator can specify `schemes` and `ports`. `include_subdomains: true` also accepts descendants separated by a dot. Host comparison normalizes ASCII case and a DNS root dot. Use an ASCII A-label for internationalized DNS names. IP literals need both `allow_ip_literals: true` and an exact literal in `hosts`. The parser rejects userinfo, fragments, malformed authorities, and ambiguous numeric host spellings.

Files are capped at 64 KiB and reject duplicate mapping keys, aliases, anchors, and non-JSON values. Argument schemas are capped at 8 KiB and use bounded depth and node counts. Regex rules use Pydantic's Rust engine with patterns capped at 160 characters and input capped at 2,048 characters. Lookaround and backreferences are rejected. [Rust regex complexity](https://docs.rs/regex/latest/regex/#complexity)

## Enforcement and evidence

The adapter validates and canonicalizes arguments, and DLP evaluates the input. The core matches the permitted action, evaluates taint and sequence rules, then checks the parameter rules and available quota. Every condition constrains the existing allow rule. A parameter or quota denial records a reason code without adding argument contents to the audit journal.

Quota buckets align to UTC epoch intervals. Each bucket tracks claims by tenant, agent, tool, and conversation when one exists. Unbound leases use their own session scope. Successful claims count even if execution later fails. Reservations, pending approvals, denied attempts, and idempotent replays consume no quota. A changed policy version or window seeds its counter from committed claims in the bucket, including claims from before the rule was introduced. The claim, budget, approval consumption, counter update and authorization journal entry commit together. On commit failure the gateway returns `AUDIT_WRITE_FAILED` and emits an independent operations alert.

Shadow evaluates the candidate's parameter rules against the same normalized request and its quota against prior committed claims. `policy.shadow_evaluated` records the hypothetical verdict and the effective and candidate versions. The candidate has no claim or quota write authority.

## Production and local operation

The environment-based server and Compose default to `SOC_DEPLOYMENT_MODE=production`. Production rejects `PUT /admin/agents/{agent_id}/policy` with `403 REVIEWED_POLICY_REQUIRED` for an authorized, well-formed request. Register production agents with `"policy":{"rules":[]}`, then publish their first nonempty version through review. Active policies already stored at upgrade remain effective.

1. Issue an owner key for proposal and publication and a reviewer key with `review_policy`. Owners and analysts have review capability.
2. A trusted host administrator maps enrolled key IDs to stable subject names in `SOC_POLICY_OPERATOR_SUBJECTS`, a JSON object with one lowercase identifier per subject. Map all keys for a person to the same subject. Keep distinct operators in control of their own keys. Reload the service configuration after enrollment.
3. Stage the file against the current version. A different enrolled subject reviews the exact digest. Publish with an enrolled owner key. The server rechecks both original credentials, the subjects, the candidate digest and the active base before it commits. An expired, revoked, or reassigned reviewer requires a fresh proposal and review.

The bootstrap key can issue operator keys through the normal identity API and register empty policies. Production policy review requires host enrollment, which the HTTP API cannot grant. A competing publication from the same base returns `409 POLICY_BASE_CHANGED`. Pre-upgrade proposals without subject evidence must be restaged for production.

`SOC_DEPLOYMENT_MODE=local` is the compatibility boundary for offline fixtures and local development. The Windows development launcher selects it unless another mode is set. The local owner-direct route records successful updates as `policy.updated` with `OWNER_DIRECT_UPDATE`. Rejections at the route and oversized direct requests reaching the app are journaled as `policy.direct_update_rejected`. Audit storage failures deny the request and emit an operations alert. Production has no direct or emergency publication override.

## Console, CLI and HTTP API

In **Policy governance**, select the agent and open or paste a YAML or JSON file. Validate checks format and adapter support. Compare shows the rule diff against the active version. Dry run shows aggregate observations and counts for allow, deny, require approval, and unavailable. Create the draft, review from the independent credential, and publish the reviewed version. A previously shadowed digest requires a promotion reason. Use **Propose rollback** on an earlier version to open the same review flow.

Run the CLI from the checkout. It reads the requesting operator's bearer token from `SOC_POLICY_OPERATOR_KEY`. The default service origin is `http://127.0.0.1:8765`. For a remote service supply `--url` with its HTTPS origin. The agent ID, change ID, and digest come from the API or console.

```sh
python -m scripts.policy_admin validate AGENT_ID policy.yaml
python -m scripts.policy_admin diff AGENT_ID policy.yaml
python -m scripts.policy_admin dry-run AGENT_ID policy.yaml --limit 100
python -m scripts.policy_admin propose AGENT_ID policy.yaml --expected-version 1
python -m scripts.policy_admin review CHANGE_ID CANDIDATE_DIGEST
python -m scripts.policy_admin publish CHANGE_ID CANDIDATE_DIGEST
python -m scripts.policy_admin rollback AGENT_ID --expected-version 2 --source-version 1
```

Use the reviewer's credential for `review` and the owner's credential for `propose`, `publish`, and `rollback`. A rollback command stages a proposal. Review and publish its returned change ID and digest to make it effective as a new version.

| Route | Role and input |
| --- | --- |
| `POST /admin/agents/{agent_id}/policy/validate` | Reader. `format` is `yaml` or `json` and `content` is the UTF-8 policy file as a string. Returns format and adapter coverage evidence. |
| `POST /admin/agents/{agent_id}/policy/diff` | Reader. Same file envelope. Returns changes against the active version. |
| `POST /admin/agents/{agent_id}/policy/dry-run` | Reader. Same file envelope plus optional `limit` from 1 to 500 and an exclusive `before` journal sequence cursor. |
| `POST /admin/agents/{agent_id}/policy-drafts/file` | Owner. File envelope and exact `expected_version`. The existing JSON-object draft route also remains available. |
| `POST /admin/policy-changes/{change_id}/review` | Authorized independent reviewer. Exact `candidate_digest` and `verdict` of `approve` or `reject`. |
| `POST /admin/policy-changes/{change_id}/publish` | Owner. Exact reviewed digest and optional `reason`. The existing `/activate` route uses the same enforcement. |
| `POST /admin/agents/{agent_id}/policy-rollbacks` | Owner. Current `expected_version` and earlier `source_version`. Review and publish the result. |

The preview routes use read-only snapshots for successful, malformed and unauthorized requests. Dry-run samples the agent's decision observations in journal order and checks available DLP-clear tool arguments against the stored binding. Results contain aggregate counts and pagination metadata. Pending and claimed observations of one operation can both appear. Masked or missing evidence is counted as unavailable. Dry run makes no approvals, reservations, outbound calls, counter changes, or journal writes.

## Upgrade and recovery

1. Back up the populated WAL database before applying migration `0009`. Verify the backup's sequence and chain head with `verify_audit.py`.
2. Start the updated application. The migration installs immutable version and candidate guards, backfills the server-derived rate scope on prior tool claims, and indexes tool claim history. Dry-run reuses the existing journal indexes. It checks that stored decisions have an existing tenant-scoped policy version. Audit event bytes and canonical version `1` digests are preserved.
3. Verify the upgraded journal and take a new consistent WAL backup. Restore it into a disposable database and compare the head, sequence and canonical versions. Check that already-claimed conversation quota is still enforced after lease rotation.
4. To revert the active rules, use a reviewed policy rollback. To revert the application and schema, stop writers and restore the verified pre-upgrade backup with the matching release in a new data path. The older backup lacks post-snapshot writes, so retain the newer database and journal evidence.

```sh
python scripts/backup_sqlite.py --db data/soc.sqlite3 --output /restricted/backups/soc-before-0009.sqlite3 --require-journal
python scripts/verify_audit.py --db /restricted/backups/soc-before-0009.sqlite3
```

Sensitive policy manifests, bound identities, and rate scope fields are in the central sensitive-column registry.

## Limits

- The URL controls validate the parsed URL and hostname at authorization. DNS changes or rebinding after validation, resolved addresses, and infrastructure egress enforcement remain outside this check.
- The rules enforce literal normalized values and declared numeric, schema and regex constraints. Semantic synonyms require explicit rules. The built-in catalogue connector uses its fixed server-configured endpoint.
- Counters are single-node SQLite controls until Phase 3.2. Fixed UTC buckets allow up to two buckets' quotas across a boundary. Separate conversations have separate quotas.
- Dry-run reports available tool evidence. Historical connector destinations and sequence state are unavailable in this replay. A report omits hypothetical live budgets, approval consumption, and execution outcomes.
- Production subject enrollment trusts the host administrator and each operator's control of their key. Enterprise identity proof, MFA, and independent audit anchoring are later phases.
