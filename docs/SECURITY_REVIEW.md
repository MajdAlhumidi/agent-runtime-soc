# Internal Blue Team readiness assessment

Scope: the standalone Agent Runtime SOC local MVP, synthetic catalogue tools, local model fixture, protected memory adapter, two agent frameworks, and operator controls. The review uses generated fixtures and local verification; it is not an independent security certification or an official competition score.

## Trust boundaries

| Boundary | Input owner | Protected resource / enforcement |
|---|---|---|
| Agent API | Agent with an issued bearer credential | Server-resolved principal, session ownership, approved task, explicit policy targets and server-calculated budget |
| Operator API | Local operator | Independent key, validated exact-action approval/rejection and scoped session state changes, audited outcomes |
| Execution adapters | Agent proposals and model output | Strict action schemas, fixed registered handlers, transactionally claimed decision, context recheck, bounded model request |
| Event intake | Core, adapters, or an instrumented agent | Server event IDs and actor attribution; reported runtime evidence stays unverified, never a permission grant |
| Evidence analyst | Redacted event facts | Read-only summary with event references, external configuration opt-in, citation membership validation |
| Storage | Local service account | SQLite WAL, foreign-key constraints, immediate transactions; local filesystem and service administration remain trusted |

## Findings and corrective actions

| Severity | Location | Evidence / impact | Corrective action and verification |
|---|---|---|---|
| High (design risk, addressed) | `app/core.py`, tool gateway, decision and approval records | Concurrent calls must not multiply a sensitive side effect or budget charge. | Atomic reservation/claim and approval consumption, stable request fingerprint, exact-action review, local side effect + outcome transaction. Repeated and concurrent synthetic approval tests verify one execution and one charge. |
| Medium (addressed) | `app/core.py` | A policy manifest and version digest could become inconsistent in persisted state. | Validate the policy contract and its digest before allowance, discovery and dispatch. A controlled corrupt-store fixture verifies denial and empty discovery. |
| Medium (addressed) | `demo_agents/langchain_sales.py` | The default SDK HTTP transport consulted this machine's proxy settings, preventing the authorized loopback integration from starting. | Use explicit local HTTP clients, with redirects disabled, for the validated loopback origin. The LangChain live integration and two-framework evaluation pass. |
| Medium (addressed) | `app/db.py`, `app/main.py` | Failure to store an audit record must not leave an unaudited local catalogue operation. | Roll back the local action/outcome transaction, preserve uncertainty and block redispatch. Operational errors use fixed codes on stderr. The audit rollback fixtures pass. |
| Low (addressed) | Dashboard and event stream | Initial loading could temporarily display zero records, and the open trace could lag a newly recorded outcome. | Show loading state, refresh selected traces from authenticated SSE updates, and verify actual browser interaction and newly arriving events. |
| Medium (remaining scope limit) | Runtime and LLM adapters | Uninstrumented actions, arbitrary third-party tools, provider-specific schemas, and general prompt-injection/DLP classification are outside the implemented coverage. | Display configured versus observed adapter paths. Keep DLP metadata explicit (`NOT_INSPECTED` when appropriate) and use only synthetic local tools for the reproducible demo. Validate and integrate additional protected adapters before widening deployment. |
| Medium (remaining deployment prerequisite) | Operator auth and SQLite data | The single local operator credential and local SQLite store do not provide an enterprise identity system, independently anchored audit retention, or encryption-at-rest for real memory content. | Keep the demo loopback-only and synthetic. Before production, add deployment-specific identity/access controls, TLS, secure storage, retention and independent integrity verification. |

## Verification

- Backend regression tests cover all three decisions, expiry and revocation, session ownership, consistency, concurrent budgets, exact approval, retries, audit rollback, true and uncertain outcomes, correlation, memory provenance, operator controls and opt-in inference with mocks.
- Live Uvicorn tests connect a custom Python agent and a real LangChain ChatOpenAI/Runnable integration through the same OpenAI-style endpoint and MCP SDK stdio gateway.
- Chrome/Playwright smoke test verifies operator login, actual streamed events, review/approval, linked trace and single execution, session freeze/resume, and evidence summary. The npm type check and production build run locally.
- `scripts/evaluate.py` records explicit synthetic case and operation counts in `evaluation-results.json`. The confidence and risk heuristics have not been calibrated against real-world security incidents.
- Wazuh samples are machine-parsed and the authenticated NDJSON export is tested. A live Wazuh collector, real external model provider, TLS deployment and Docker build/runtime are still unverified. External inference tests use mocked provider responses. Docker Compose syntax and loopback port mapping are validated locally.

## Readiness verdict

**Ready — local synthetic MVP:** the authorization core, two-framework demo, operational UI, evidence and reproducible evaluation are verified on the Windows host. **Needs verification — production or external integration:** provider compatibility, external SIEM ingestion, container runtime, multi-operator identity, broader runtime monitoring, deployment security and real-world detection evaluation. The optional model analyst does not execute actions; the offline demo summarizes evidence deterministically and identifies uncertainty.
