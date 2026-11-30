# Agent Runtime SOC

A standalone security operations center for AI agent runtimes. It connects a deterministic authorization decision to an independently recorded execution outcome, and correlates observable events into evidence-linked operator reviews. The local demonstration uses two different agent integrations and synthetic catalogue data.

**Status:** local MVP, for authorized development and synthetic demonstrations. The default model is a deterministic fixture; the default analyst is an evidence-based deterministic summary. External model inference is explicitly opt-in.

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
    C --> J["SQLite event journal"]
    L --> J
    T --> J
    R --> J
    J --> D["Detection and correlation"]
    D --> I["Incidents and evidence"]
    I --> O["Operator dashboard"]
    O --> C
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

## Supported interfaces and coverage

| Interface | Integration | Enforces / observes |
|---|---|---|
| OpenAI-style model endpoint | `POST /v1/chat/completions`, bearer agent credential, `X-SOC-Session` and stable `X-SOC-Request-ID` headers | Non-streaming supported chat request subset, configured models, internal credits and usage provenance |
| MCP gateway | MCP Python SDK, stdio transport, `python -m app.gateways.mcp_stdio` with `SOC_BASE_URL`, `SOC_AGENT_TOKEN`, `SOC_SESSION_ID` | Filtered discovery and authorization of the two registered synthetic catalogue tools |
| Protected tools | `POST /v1/tools/call` (used by MCP and runtime SDK) | Authenticated session, approved targets, policy, budget, approval, and outcome |
| Memory adapters | `POST /v1/memory/read`, `POST /v1/memory/write` | Separate read/write policy, session-owned synthetic records and provenance |
| Runtime reports | `POST /v1/runtime/observe` | Metadata observation only, explicitly marked agent-reported |
| Decision core | `POST /v1/decisions`, `GET /v1/context/{session_id}` | Durable policy result/reservation; execution still requires a gateway claim |
| Operator API | `/admin/*`, including `/admin/stream` | Separate operator bearer authentication, reviews, evidence, session freeze/resume, NDJSON export |

The discovery and execution routes support only registered handlers. Integration configuration is distinct from observed adapter activity. The system does not observe arbitrary agent network traffic, hidden model reasoning, uninstrumented local code, or direct memory access outside its adapter. It does not grant agent-supplied identities, permissions, budget overrides or approvals. Use stable opaque request IDs that contain no sensitive values.

### Policy and execution details

- The operator registers an agent using `/admin/agents` with a versioned `PolicyManifest`. Rules select a fixed action kind/name, explicit targets, approved tasks, a positive integer cost, and optional approval. The supported approval path is the bounded synthetic tool contract, permitting exact parameter review.
- Credentials use a public key ID and a high-entropy secret. Only its digest is persisted. Credential expiry/revocation, session ownership, and current policy are verified on the server. Administrative credentials are independent.
- The initial decision and budget reservation commit with their audit event. A sensitive request remains pending until the operator approves its fingerprint. The gateway claims the operation once, consumes the approval transactionally, and checks context again before the local side effect. Mock effect and outcome commit together. An uncertain/dispatched request is never automatically executed again.
- Budget credits are an internal accounting unit. Tool and memory costs come from policy; model reservation uses the normalized request size, a bounded requested output limit, and the policy cost. Actual upstream usage, when present, is reported separately. Offline fixture token counts are estimates. Credits are not an exact provider token quota or dollar estimate.
- A decision-only allowance may reserve credits until a later execution claim or a denial that releases the unused reservation. Claimed credits remain consumed even on uncertain outcomes. A repeated completed model request receives an already-claimed error because raw model outputs are deliberately not cached in the audit store. A repeated memory read returns its recorded outcome and provenance metadata without caching the memory content.
- Audit metadata includes server events, opaque IDs, policy versions, outcomes and reason codes. Raw bearer credentials, prompts, model replies and protected memory values are excluded from the event journal and SIEM export. The protected synthetic memory data itself is stored in the local database. The SQLite journal is durable application-level evidence, not proof against a privileged filesystem administrator.
- Decisions, outcome status and review signals have separate semantics. Detection groups by agent, session, task and a 15-minute window. The heuristic score counts distinct signals; confidence describes certainty of the recorded signal, not a probability of compromise. An operator can freeze one session. A probabilistic report does not automatically contain a session.

## Evaluation and verification

Run the suite after setup:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
Push-Location frontend
npm run check
npm run build
Pop-Location
.\.venv\Scripts\python.exe -m scripts.evaluate
.\.venv\Scripts\python.exe -m scripts.ui_smoke
```

The last command uses locally installed Chrome and Playwright, an isolated database and synthetic credentials. Evaluation writes `docs/evaluation-results.json` with explicit case counts, fixture review errors, linked decisions/outcomes, and local HTTP latency. The evaluation is not a real-world attack-detection benchmark. See `docs/SECURITY_REVIEW.md` for the scope of the internal readiness assessment.

## Optional external model and analyst

Default inference is offline. To enable a specific, authorized model provider, provide a dedicated operator-configured fixed HTTPS chat/completions URL, model name, separate upstream key, and `SOC_ENABLE_EXTERNAL_LLM=1`. Include that model in the agent's policy. The gateway never takes an upstream URL or provider credential from an agent request. TLS verification remains enabled and redirects are disabled. The supported request subset is intentionally limited; provider-specific tools, streaming, Responses API, and multimodal content are outside the current MVP.

`SOC_ENABLE_EXTERNAL_ANALYST=1` enables the separate optional operator-requested evidence summarizer. It receives only bounded redacted event facts and is not an execution agent. The console labels the source of each summary and verifies its citations against the evidence supplied. A real provider has not been required for the offline demo.

## Optional Wazuh integration

`GET /admin/export.ndjson?after=0&limit=500` returns flattened, sanitized security events. Configure your authorized SIEM collector to ingest these exported records. `integrations/wazuh/local_rules.xml` is a sample rule set and `sample.ndjson` is synthetic input. Validate rule IDs and behavior in your own Wazuh instance before enabling the integration. The SOC does not require Wazuh and the sample has no active response actions.

## Docker Compose

If Docker is installed, set `SOC_ADMIN_KEY` to a strong local operator credential and run `docker compose up --build`. The Compose configuration exposes only a loopback host port and mounts a persistent SQLite volume. External inference is disabled in this configuration. Docker execution and live Wazuh/provider interoperability are separate verification tasks.

## Repository layout

| Path | Purpose |
|---|---|
| `app/core.py`, `app/db.py`, `app/schemas.py` | Identity, trusted context, policy, durable claims, budgets, approvals and contracts |
| `app/gateways/` | Model, MCP, synthetic tools and memory execution adapters |
| `app/events.py`, `app/detection.py`, `app/cases.py` | Normalized journal, review correlation and evidence views |
| `app/analyst.py` | On-demand evidence summaries |
| `runtime_sdk/`, `demo_agents/` | Supported integrations and two runnable agent examples |
| `frontend/` | TypeScript/React operator dashboard |
| `tests/`, `scripts/` | Regression, live-service, browser and evaluation workflows |
| `integrations/wazuh/` | Optional SIEM samples |
