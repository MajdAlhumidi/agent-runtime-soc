# Agent Runtime SOC

A standalone security operations center for AI agent runtimes. It connects a deterministic authorization decision to an independently recorded execution outcome, and correlates observable events into evidence-linked operator reviews. The local demonstration uses two different agent integrations and synthetic catalogue data.

**Release 0.2.0 (V2):** local defensive SOC, for authorized development and synthetic demonstrations. V2 adds an evidence-backed posture view, scoped operator roles, credential rotation, reviewed policy lifecycle, conservative content guards, transactional session containment, local audit verification and verified backups. The default model is a deterministic fixture; the default analyst is an evidence-based deterministic summary. External model inference is explicitly opt-in.

The operator console groups operations, protection and administration. Both overview charts count the latest linked authorization record per decision ID in the same selected window of the loaded journal. Earlier evaluations, unlinked denials and authentication rejections count as Other events. The incident queue shows the opening evidence signal and labels heuristic risk as Low (0–24), Medium (25–49), High (50–74), or Critical (75–100). Search, filtering, pagination and the investigation drawer preserve separate authorization and execution evidence.

## Architecture

```mermaid
flowchart TD
    A["Custom Python / LangChain"] --> L["LLM gateway"]
    A --> T["MCP stdio tool gateway"]
    A --> R["Runtime SDK"]
    L <--> C["Security core"]
    T <--> C
    R <--> C
    L --> M["Configured model / fixture"]
    T --> F["Synthetic tools"]
    R --> P["Protected memory"]
    C --> J["SQLite journal + integrity chain"]
    L --> J
    T --> J
    R --> J
    J --> D["Detection and correlation"]
    D --> I["Incidents and evidence"]
    I --> O["Operator dashboard"]
    O --> B["Operator roles / policy review"]
    B --> C
    C --> S["Scoped response policy"]
    S --> J
    J --> P2["Security posture / verification"]
    P2 --> O
    J --> W["Optional NDJSON export"]
```

The security core resolves agent identity, session ownership, approved task, policy version and budget from its registry. The execution gateways exclusively dispatch registered operations after authorization and commit structured outcomes. A transactional claim prevents repeat dispatch. The operator sees the request, decision, optional approval, and outcome along one trace.

Modules are intentionally kept in a single FastAPI service with SQLite. MCP stdio is a small protocol adapter run for each authorized local client; it forwards to the same core. React/TypeScript is served by FastAPI after the frontend build, and authenticated Server-Sent Events refresh the console.

## Requirements and Windows setup

Tested with Windows, Python 3.12, Node.js 24, npm and Git. Docker is optional. The setup and startup scripts use PowerShell.

```powershell
Set-Location D:\agent\agent-runtime-soc
.\scripts\setup.ps1
.\scripts\start.ps1
```

Open **http://127.0.0.1:8765/**. The startup script creates `data/operator.key` if no operator key environment variable is configured. Open that local file in an editor and enter its value in the dashboard login. Keep it private. The key and database are excluded from version control. The service binds to loopback by default. Do not expose this local MVP directly to an untrusted network.

### Publish vetted commits to the existing GitHub repository

On the owner's **normal interactive Windows session**, use the publishing launcher to configure the official Git Credential Manager sign-in once and push. The launcher runs the standalone Python Git helper using the project's existing Python installation. It does not start PowerShell or load a `.ps1` script, so it does not require changing PowerShell's execution policy. Telemetry preferences are set for the child processes without changing system-wide preferences:

```powershell
Set-Location D:\agent\agent-runtime-soc
.\scripts\publish.cmd -Connect -Store wincredman
```

After the successful secure sign-in, subsequent verified, clean commits can be pushed with `.\scripts\publish.cmd`. The launcher invokes `publish.py`, which accepts only the established `MajdAlhumidi/agent-runtime-soc` GitHub origin and the `main` branch. It uses GCM with Windows Credential Manager or encrypted DPAPI storage, keeps TLS verification enabled, never stages files or force-pushes, and checks the actual remote main SHA after a successful push. Use `-VerifyOnly` to compare the remote SHA without pushing (a successful read does not prove write authorization), or `-Check` for a non-network configuration check. An explicit `-Store dpapi` is available when supported by the Windows user profile. The tool checks access to the protected credential store and the expected account before attempting a write. `-Connect` explicitly requests official browser reauthentication and refreshes the saved account. In a restricted or non-interactive execution session, Windows credential access may be unavailable; do not replace secure storage with a plaintext token or disable TLS. The owner's normal Windows session must complete authentication if the managed session cannot access it. Telemetry opt-outs apply to the child process and supported components only: they cannot change an already-running parent application's telemetry or override network security policy. Never share a token or password in chat.

**Upgrading from V1:** stop any old process writing to this database and retain a verified SQLite backup before starting V2. The additive migration creates new tables and baselines existing audit records without rewriting their payloads. The baseline is not retroactive proof of their authenticity. Do not run old and new writers against the same database or downgrade the writer after migration.

Once V2 is running, these commands make and verify a new, non-overwriting local backup (no external upload or automatic restore):

```powershell
.\.venv\Scripts\python.exe .\scripts\backup_sqlite.py --require-journal
.\.venv\Scripts\python.exe .\scripts\backup_sqlite.py --verify-only
.\.venv\Scripts\python.exe .\scripts\verify_audit.py --db data/soc.sqlite3
```

Migration `0011` encrypts registered sensitive fields in SQLite and its backups. Restore with the wrapping keys that match the snapshot. Keep the key directory separate from database backups. See the [encryption, upgrade and recovery guide](docs/encryption-at-rest.md).

Migration `0012` adds issuer-verified catalogue delegation. Configure exact resource ownership and use the [on-behalf-of operator guide](docs/on-behalf-of-identity.md) for issuance, revocation and restore.

Migration `0013` adds encrypted lease-private memory with bounded expiry, revision checks and server-derived provenance. See the [memory security operator guide](docs/memory-security.md).

Migration `0014` adds policy-bound scoped circuit breakers for retries, spend velocity, and behavioral drift. See the [circuit breaker guide](docs/circuit-breakers.md).

Migration `0015` adds authoritative agent inventory, lifecycle controls, deterministic risk tiers, and unmanaged-agent triage. See the [agent inventory guide](docs/agent-inventory.md).

In another PowerShell terminal:

```powershell
Set-Location D:\agent\agent-runtime-soc
.\scripts\demo.ps1
```

1. The demo provisions a Python agent and a LangChain agent, with individual credentials and server-owned sessions.
2. The Python agent uses the model fixture to propose a synthetic 10% catalogue discount through MCP. The tool is pending; its execution count is zero.
3. In **Approvals**, select the specific request and approve it. The agent retries the exact request, then sends a duplicate to confirm idempotency.
4. Open **Decisions → Open trace**. The trace shows the original request, policy decision, approval grant and consumption, observed outcome, and exactly one confirmed mock execution. Use **Refresh trace** to fetch the latest outcome.
5. The LangChain agent performs a catalogue lookup. The runtime SDK records protected memory and a synthetic review signal. The **Agents**, **Events**, and **Incidents** pages show independent observed paths and evidence.

For a non-interactive synthetic smoke demo, use `.\scripts\demo.ps1 -AutoApprove`. The optional switch explicitly performs the demo operator's approval; regular operation waits for the dashboard review.

## V2 operator workflow

1. **Security Posture:** seven evidence-linked control assessments, an agent-by-agent declaration/observation matrix, active/expiring keys, local journal status, response records, and a residual-risk register. Open any evidence link to inspect the original event. A configured path is not proof of interception; runtime SDK reports are observation only.
2. **Identity:** log in as the bootstrap owner and issue a scoped, expiring operator key for each authorized operator. A new key is shown once and kept only in the current browser view. Use separate credentials for review and response; rotate/revoke agent keys through the same page. Rotation immediately revokes the old key in the same transaction as issuance and audit.
3. **Governance:** as owner, select an agent, edit the candidate policy JSON, and create a draft against its active version. Review the before/after rule comparison, exact candidate and digest using a *different* authorized credential (for example an analyst in a separate browser profile). Return as owner to activate. A rollback proposes the old manifest as a new version and follows the same review. A stale candidate or changed digest cannot activate. The legacy owner-only `PUT /admin/agents/{id}/policy` remains a separately audited direct-update API; the UI uses staged review.
4. **Candidate Policy Shadowing:** select a draft in **Policy Governance**, then compare the effective decision and candidate result in **Shadow Report**. Promote a shadowed policy after an independent review and provide a reason for the audit journal. [Shadow operator guide and API reference](docs/shadow-policy.md)
5. **Response authorization:** manual review is the default. An owner may explicitly enable **budget freeze** for an individual agent and its current policy version. Only a new, core-generated `BUDGET_EXHAUSTED` denial can freeze that exact active session. The denial, containment, and linked response event commit together. A policy revision makes the playbook ineffective until reauthorized. A risk score, model, reported concern, or historical event cannot invoke this playbook.
6. **Local audit integrity**. Choose **Verify full journal**. The scan checks a consistent SQLite snapshot and reports the first inconsistent sequence when it can locate one. An inconsistency blocks protected writes and degrades service health. A damaged chain also prevents startup. Preserve the database and investigate a verified backup. [Journal verifier, API and recovery guide](docs/audit-integrity.md)
7. **Data protection policy**. Review the active DLP version in **Security Posture**. Owners can publish per-class settings for detection, masking, blocking, and sanitized input approval. [DLP operator guide, API, and limits](docs/dlp.md)
8. **Session provenance**. Review active taint in **Agents**, and the bound snapshot in **Approvals** or a decision trace. Govern deterministic taint conditions through the policy workflow. [Provenance and taint guide](docs/provenance.md)
9. **Sequence policy**. Add ordered steps or count thresholds to a rule in **Policy Governance** and compare results in **Shadow Report** before promotion. [Rule schema, operation, and recovery](docs/sequence-policy.md)
10. **Parameter policy and policy files**. Constrain canonical tool arguments, review a YAML or JSON candidate, and publish an immutable version. [Policy file format, CLI, and production enrollment](docs/parameter-policy.md)
11. **MCP registry**. Review upstream server identities and exact tool descriptors, inspect quarantine evidence, and publish replacement pins. [MCP setup, API, and recovery](docs/mcp-registry.md)

| Local operator role | Capabilities |
|---|---|
| Owner (including bootstrap) | Read, manage identities/agents/sessions, stage and activate policies, review another credential's draft, respond, triage, summarize |
| Analyst | Read, review another credential's policy draft, triage, evidence summaries |
| Responder | Read, exact action approval/rejection, scoped freeze/resume, triage |
| Viewer | Read-only security records and posture |
| Session issuer | Create or renew sessions and read session metadata for explicitly allowlisted agents |

These are real server-side capability checks with revocation rechecked at mutation time and during event streaming. Separate credentials are not proof that two different humans performed review. No SSO, MFA, enterprise tenant isolation or identity provider is implemented.

### Session per conversation for webhook bots

| Credential | Use |
|---|---|
| `SOC_ADMIN_KEY` | Bootstrap owner configured on the SOC host. Rotate it and reserve it for recovery after provisioning individually named owner, analyst and responder credentials. |
| `OPERATOR_KEY` | Example variable for a named, expiring `opk_` credential. Its role determines operator access. Use a named owner for provisioning. |
| `SESSION_ISSUER_KEY` | Named `opk_` credential with the `session_issuer` role. Hold it in the trusted webhook backend that issues sessions. Its allowlist and expiry are set by an owner. |
| `SOC_AGENT_TOKEN` | A single agent's `agk_` credential for protected `/v1/` operations. |

1. Register each agent with its own policy and issue a session issuer key in **Identity**, or as a named owner via `POST /admin/operators` with `{"label":"uchat-session-service","role":"session_issuer","allowed_agent_ids":["registered-agent-id"],"ttl_seconds":604800}`. Store the returned `operator_token` in the backend's secret store. A session issuer can call `GET /admin/sessions` with optional `agent_id` and `session_id` filters to check its agents' session metadata. Global journal, policy, approval, incident and identity administration routes return 403 for this role.
2. After validating and routing a UChat or WhatsApp webhook, map the provider conversation ID to a stable opaque ID. Choose the registered agent, approved task and budget from trusted service configuration. Call `POST /admin/sessions` with the session issuer bearer credential and a body like the following.

   ```json
   {
     "agent_id": "registered-agent-id",
     "approved_task": "sales",
     "budget_limit": 3000,
     "ttl_seconds": 86400,
     "external_conversation_id": "uchat:store-a:conversation-811",
     "reuse_active": true
   }
   ```

   The example assigns 3,000 internal credits to one conversation. The model gateway charges the policy base cost plus the normalized UTF-8 request size and requested output token limit. The fixture request `lookup SKU-100` with `max_tokens: 128` costs 252 credits at base cost 1. Set the session limit using the `cost_units` observed in **Decisions** for your workload. For a tool-only task with a fixed one-credit cost, 100 credits cover up to 100 operations.

3. Use the returned `session_id` for the agent token's protected calls. A new session returns HTTP 201. Reuse returns HTTP 200 with the original session, spent credits, limit and expiration. It leaves in-flight operations and the agent credential intact. If the approved task differs, the request returns `409 SESSION_TASK_MISMATCH`. For an unfrozen conversation, `reuse_active: false` explicitly replaces the current lease. The server stores a digest of the external conversation identifier.
4. Use a stable ID per logical operation, such as `uchat:message-42:llm_1` in `X-SOC-Request-ID` or `uchat:message-42:tool_1` in the tool's `request_id` field. Preserve the same ID and canonical request parameters during retries. Use opaque IDs within the 80-character limit and include a stable namespace when several channels share an agent. An already claimed completion returns `409 REQUEST_ALREADY_CLAIMED`. A previously recorded ID presented under a new lease for the same conversation returns `REQUEST_BOUND_TO_PREVIOUS_SESSION` while that history is retained. Handle both as duplicate-delivery conditions in the webhook backend.

When a conversation returns `409 SESSION_FROZEN`, an owner or responder can open **Agents → Session control** and choose **Unfreeze session**. Search by full session ID to locate records outside the latest 500. The API equivalent is `POST /admin/sessions/{session_id}/state` with `{"state":"active"}`. The journal records `session.state_changed` with reason `SESSION_UNFROZEN`, the operator ID and both states. The original lease resumes if still valid. Unfreezing after expiry closes that lease and lets the issuer create a fresh one on the next request. Session issuer keys have session API access only. Use a dashboard operator key for the browser console.

Rotate the expiring issuer and agent credentials separately. Conversation renewal manages session leases and budgets. Keep agent identity, task and budget selection in the trusted backend and SOC registry.

## Supported interfaces and coverage

| Interface | Integration | Enforces / observes |
|---|---|---|
| OpenAI-style model endpoint | `POST /v1/chat/completions`, bearer agent credential, `X-SOC-Session` and stable `X-SOC-Request-ID` headers | Non-streaming supported chat subset, configured models, internal credits, usage provenance, recognized credential guard at input and output |
| MCP gateway | MCP Python SDK, stdio transport, `python -m app.gateways.mcp_stdio` with `SOC_BASE_URL`, `SOC_AGENT_TOKEN`, `SOC_SESSION_ID` | Filtered discovery and authorization of the two registered synthetic catalogue tools |
| Protected tools | `POST /v1/tools/call` (used by MCP and runtime SDK) | Authenticated session, approved targets, policy, budget, approval, and outcome |
| Memory adapters | `POST /v1/memory/read`, `POST /v1/memory/write`, `POST /v1/memory/delete` | Lease-private records, bounded TTL, independent operation policies, and provenance |
| Runtime reports | `POST /v1/runtime/observe` | Metadata observation only, optional bounded content origin, explicitly marked untrusted and agent-reported |
| SDK content provenance | `POST /v1/runtime/ingest` or `RuntimeClient.ingest()` | Inspects text submitted into an active lease and records server-derived labels |
| Decision core | `POST /v1/decisions`, `GET /v1/context/{session_id}` | Durable policy result/reservation; execution still requires a gateway claim |
| Operator API | `/admin/me`, `/admin/operators`, `/admin/agents/{id}/credentials`, `/admin/stream` and existing review routes | Separate local role-scoped bearer credentials, credential lifecycle, evidence, session responses, NDJSON export |
| Posture / governance | `/admin/posture`, `/admin/audit/verify`, `/admin/agents/{id}/policies`, `/policy-drafts`, `/policy-rollbacks`, `/admin/policy-changes/{change_id}/review`, `/activate`, `/admin/agents/{id}/response-policy` | Evidence-backed assessment, local integrity verification, explicit version-bound review/activation/rollback and containment authorization |
| Candidate policy shadowing | `PUT /admin/agents/{agent_id}/shadow`, `DELETE /admin/agents/{agent_id}/shadow/{change_id}`, `GET /admin/shadow/report` | Owner-selected draft evaluation, audited evidence, grouped JSON/CSV report and reviewed promotion |
| Data protection | `GET /admin/dlp-policy`, `PUT /admin/dlp-policy` | Read the active tenant policy or publish versioned per-class actions as owner |

The discovery and execution routes support only registered handlers. Integration configuration is distinct from observed adapter activity. The system does not observe arbitrary agent network traffic, hidden model reasoning, uninstrumented local code, or direct memory access outside its adapter. It does not grant agent-supplied identities, permissions, budget overrides or approvals. Use stable opaque request IDs that contain no sensitive values.

The OpenAI SDK and LangChain's `ChatOpenAI` send `Authorization: Bearer <agent_token>` automatically when you set `api_key=agent_token`. Point the client at the SOC's `/v1` base URL and supply only the two SOC headers per request.

```python
headers = {
    "X-SOC-Session": session_id,
    "X-SOC-Request-ID": request_id,
}
reply = client.chat.completions.create(
    model="soc-fixture-sales",
    messages=[{"role": "user", "content": "lookup SKU-100"}],
    max_tokens=128,
    stream=False,
    extra_headers=headers,
)
```

For `ChatOpenAI` configured with `streaming=False` and `use_responses_api=False`, pass `extra_headers=headers` to `invoke` for each call. [OpenAI Python request options](https://github.com/openai/openai-python#undocumented-request-params)

### Policy and execution details

- The operator registers an agent using `/admin/agents` with a versioned `PolicyManifest`. Rules select a fixed action kind/name, explicit targets, approved tasks, a positive integer cost, and optional tool approval. The DLP policy can require review of a sanitized input within the effective authorization rules.
- Credentials use a public key ID and a high-entropy secret. Only its digest is persisted. Credential expiry/revocation, session ownership, and current policy are verified on the server. Administrative credentials are independent.
- The initial decision and budget reservation commit with their audit event. A sensitive request remains pending until the operator approves its fingerprint. The gateway claims the operation once, consumes the approval transactionally, and checks context again before the local side effect. Mock effect and outcome commit together. An uncertain/dispatched request is never automatically executed again.
- Budget credits are an internal accounting unit. Tool and memory costs come from policy; model reservation uses the normalized request size, a bounded requested output limit, and the policy cost. Actual upstream usage, when present, is reported separately. Offline fixture token counts are estimates. Credits are not an exact provider token quota or dollar estimate.
- A decision-only allowance may reserve credits until a later execution claim or a denial that releases the unused reservation. Claimed credits remain consumed even on uncertain outcomes. A repeated completed model request receives an already-claimed error because raw model outputs are deliberately not cached in the audit store. A repeated memory read returns its recorded outcome and provenance metadata without caching the memory content.
- Audit metadata includes server events, opaque IDs, policy versions, outcomes and reason codes. Raw bearer credentials, prompts, model replies and protected memory values are excluded from the event journal and SIEM export. The protected synthetic memory data itself is stored in the local database. The SQLite journal is durable application-level evidence, not proof against a privileged filesystem administrator.
- Local DLP checks protected model, tool, memory, and analyst traffic for recognized credentials and PII. Configured per-class rules mask, block, or require review of sanitized input. The journal records class indicators and release status. New memory records retain the `demo_unverified` classification and SDK `content_origin` reports remain untrusted metadata. [DLP scope and limits](docs/dlp.md#limits)
- Taint conditions and the outbound trifecta guard run before dispatch. Bound conversations retain their taint across leases. [Policy contract and migration](docs/provenance.md)
- Sequence conditions can deny or hold an action before dispatch based on recent claims, releases, failures and denials. Bound conversations retain their history across leases. [Sequence policy and limits](docs/sequence-policy.md)
- An observed model execution may be successful while its output is withheld by the guard or a changed session/credential/policy. `release_status` is separate from the execution `status` and means permission to release, not proof that a client received the response. Containment blocks later protected operations; an already-dispatched external call cannot be guaranteed to stop or be rolled back.
- The journal hash link and local checkpoint commit with each event. New records use canonical version `1` while historical records keep their original digests. The tail is verified before each append, and full scans run at startup and on explicit verification. The chain and checkpoint share a SQLite database, so verification cannot establish integrity against a complete rewrite of both.
- Decisions, outcome status, review signals, risk and response authorization have separate semantics. Detection groups by agent, session, task and a 15-minute window. The heuristic score counts distinct signals; confidence describes certainty of the recorded signal, not a probability of compromise. The authorized responder can freeze one session manually, and the optional playbook is explicit and budget-denial-only. A probabilistic report never automatically contains a session.

## Evaluation and verification

Run the suite after setup:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe .\scripts\check_security_invariants.py
Push-Location frontend
npm run check
npm run build
npm run test:ui-smoke
Pop-Location
.\.venv\Scripts\python.exe -m scripts.evaluate
.\.venv\Scripts\python.exe .\scripts\backup_sqlite.py --verify-only
```

The UI smoke command uses locally installed Chrome by default, an isolated database and synthetic credentials. GitHub Actions runs the browser suite with Node 22 and Playwright Chromium, then exercises Docker readiness, the synthetic approval demo and WAL backup permissions on Ubuntu. The backup verification command checks the V2 database selected by `SOC_DB_PATH`. Its default path is `data/soc.sqlite3`. Evaluation runs the published synthetic regression corpus and writes JSON and Markdown with per-category counts, Wilson intervals and offline gateway latency. The previous eight review fixtures are retained as a separate series. See the [evaluation results and limits](docs/evaluation-results.md). [Security review](docs/SECURITY_REVIEW.md) · [V2 architecture](docs/V2_ARCHITECTURE.md)

## Optional external model and analyst

Default inference is offline. To enable a specific, authorized model provider, provide a dedicated operator-configured HTTPS chat/completions URL, model name, a scoped lease reference, and `SOC_ENABLE_EXTERNAL_LLM=1`. Existing deployments can still use the server's static upstream key. Include that model in the agent's policy. The gateway never takes an upstream URL or provider credential from an agent request. TLS verification remains enabled and redirects are disabled. The supported request subset is intentionally limited; provider-specific tools, streaming, Responses API, and multimodal content are outside the current MVP.

`SOC_ENABLE_EXTERNAL_ANALYST=1` enables the separate optional operator-requested evidence summarizer. It receives only bounded redacted event facts and is not an execution agent. The request is audited before inference, the role is rechecked before release, and the outcome is recorded. The console labels the source of each summary; invalid evidence citations or recognized credential contents cause a deterministic offline fallback. A real provider has not been required for the offline demo.

## Read-only store catalogue

Use the `store_catalog_lookup` policy rule for a private, fixed store API. Each allowed dispatch acquires a scoped server-held credential. HTTP tools and MCP share the same authorization and outcome journal. See [credential brokering](docs/credential-brokering.md) and [agent egress isolation](deploy/README.md).

## Optional Wazuh integration

`GET /admin/export.ndjson?after=0&limit=500` returns flattened, sanitized security events. Configure your authorized SIEM collector to ingest these exported records. `integrations/wazuh/local_rules.xml` is a sample rule set and `sample.ndjson` is synthetic input. Validate rule IDs and behavior in your own Wazuh instance before enabling the integration. The SOC does not require Wazuh and the sample has no active response actions.

## Linux with Docker Compose

Use a current Docker Engine and Compose plugin. Clone over HTTPS when the repository is public. For a private repository, configure a read-only SSH Deploy Key on the deployment host and use `git@github.com:MajdAlhumidi/agent-runtime-soc.git` as the clone URL. [Docker Engine installation](https://docs.docker.com/engine/install/) · [GitHub Deploy Keys](https://docs.github.com/en/authentication/connecting-to-github-with-ssh/managing-deploy-keys)

```sh
git clone --branch main https://github.com/MajdAlhumidi/agent-runtime-soc.git "$HOME/agent-runtime-soc"
cd "$HOME/agent-runtime-soc"
if [ ! -e .env ]; then
  (
    umask 077
    soc_key=$(openssl rand -hex 32) &&
      printf 'SOC_ADMIN_KEY=%s\n' "$soc_key" > .env
  )
fi
docker compose config --quiet
docker compose up -d --build --wait
curl --fail --silent --show-error http://127.0.0.1:8765/health
```

Compose starts in production policy mode. Populate `SOC_POLICY_OPERATOR_SUBJECTS` in the private deployment configuration before publishing nonempty agent policies. For the synthetic demo on an isolated local service, set `SOC_DEPLOYMENT_MODE=local` in `.env` before starting Compose. Follow the [production enrollment steps](docs/parameter-policy.md#production-and-local-operation).

The healthcheck waits for HTTP 200 and a JSON status of `ready`. Compose publishes `127.0.0.1:8765:8765` and persists SQLite and its WAL in `soc-data`. A fresh named volume inherits the image's private data directory owned by UID/GID `10001:10001`. Keep default volume copy-up enabled. [Docker volumes](https://docs.docker.com/engine/storage/volumes/)

To open the dashboard from your workstation, forward its local port `8876` to port `8765` on the server.

```sh
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8876:127.0.0.1:8765 user@SERVER_IP
```

Open [http://127.0.0.1:8876](http://127.0.0.1:8876/) in a browser on your workstation. Use `SOC_ADMIN_KEY` for initial sign-in and issue a named `Owner` key under **Identity**. Verify access with the named key before rotating `SOC_ADMIN_KEY` in the private `.env`. Apply the new key with `docker compose up -d --wait soc` from the checkout. Use the named owner day to day and keep bootstrap access for recovery.

For schema upgrades, verify a backup and compare the audit journal after startup. Review the recovery procedure and migration-specific instructions. [Storage recovery](docs/storage-migrations.md) · [Shadow policy migration](docs/shadow-policy.md#upgrade-and-recovery) · [Audit canonical migration](docs/audit-integrity.md#upgrade-backup-and-rollback)

For a volume created by the previous image, take a verified backup and stop the old writer before upgrading. If the existing files have a different owner, migrate permissions on that volume once with the rebuilt image.

```sh
docker compose stop soc
docker compose build soc
docker compose run --rm --no-deps --user 0:0 soc sh -c \
  'chown -hR 10001:10001 /app/data && chmod 0700 /app/data && find /app/data -maxdepth 1 -type f -name "soc.sqlite3*" -exec chmod 0600 {} +'
docker compose up -d --wait
```

External model inference defaults to the fixture. To opt in, set `SOC_ENABLE_EXTERNAL_LLM=1` and configure `SOC_LLM_UPSTREAM_URL`, `SOC_LLM_UPSTREAM_MODEL` and `SOC_LLM_SECRET_REF` on the SOC service. Mount the lease directory using the [deployment example](docs/credential-brokering.md#configure-provider-access). Use `SOC_LLM_UPSTREAM_KEY` for legacy settings. The upstream URL must be a fixed HTTPS chat/completions endpoint, and the model must be permitted by the agent's policy. Compose keeps external analyst inference disabled.

**Keep HTTPS private.** Bind the Caddy or Nginx listener exclusively to the WireGuard, Tailscale or VPC address. Permit ingress on port `443` only from authorized private hosts using ACLs and firewall rules. Proxy to `http://127.0.0.1:8765` and set upstream `Host: 127.0.0.1:8765` for the service's trusted-host check. Use a certificate trusted by clients, exclude authorization headers from logs, and preserve streaming for the operator event feed. HTTPS-capable clients use the private endpoint. The shipped demo SDK and MCP client require a loopback origin. [Caddy interface binding](https://caddyserver.com/docs/caddyfile/directives/bind) · [Caddy upstream headers](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy#headers)

Add the cron entry to the deployment account's crontab. The backup runs at 02:15 in the host cron timezone and writes to `/app/data/backups` inside the SOC volume.

```cron
15 2 * * * cd "$HOME/agent-runtime-soc" && /usr/bin/docker compose exec -T soc python /app/scripts/backup_sqlite.py --require-journal --db /app/data/soc.sqlite3 --output-dir /app/data/backups
```

`scripts/backup_sqlite.py` uses SQLite's online backup API. It checks database integrity, foreign keys and the SOC journal before publishing a timestamped `0600` snapshot on Linux. Keep backups on restricted, encrypted storage and retain a copy outside the application volume. In the repository checkout, verify a copied SOC snapshot with `python scripts/backup_sqlite.py --verify-only --db /path/to/snapshot.sqlite3`. [Python SQLite backup API](https://docs.python.org/3/library/sqlite3.html#sqlite3.Connection.backup)

## Repository layout

| Path | Purpose |
|---|---|
| `app/core.py`, `app/db.py`, `app/schemas.py` | Identity, trusted context, policy, durable claims, budgets, approvals and contracts |
| `app/storage/` | Server-scoped repository, SQLite schema migrations, and sensitive field registry |
| `app/identity.py`, `app/governance.py`, `app/response.py` | Local RBAC, exact policy change lifecycle and one scoped preauthorized response |
| `app/shadow.py`, `app/shadow_report.py` | Candidate policy selection and evaluation, plus grouped journal reports |
| `app/dlp.py`, `app/dlp_policy.py`, `app/guardrails.py` | Bounded format detection, sanitized projections, and versioned DLP policy |
| `app/provenance.py` | Server source labels, monotone conversation taint, and deterministic taint conditions |
| `app/sequence_policy.py` | Versioned ordered and count predicates over bounded gateway history |
| `app/audit.py`, `app/posture.py`, `scripts/verify_audit.py`, `scripts/backup_sqlite.py` | Local integrity chain and verifier, evidence inventory and verified online SQLite snapshots |
| `app/gateways/` | Model, MCP, synthetic tools and memory execution adapters |
| `app/events.py`, `app/detection.py`, `app/cases.py` | Normalized journal, review correlation and evidence views |
| `app/analyst.py` | On-demand evidence summaries |
| `runtime_sdk/`, `demo_agents/` | Supported integrations and two runnable agent examples |
| `frontend/` | TypeScript/React operator dashboard |
| `tests/`, `scripts/` | Regression, live-service, browser and evaluation workflows |
| `integrations/wazuh/` | Optional SIEM samples |
