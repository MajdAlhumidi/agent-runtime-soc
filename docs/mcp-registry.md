# MCP server registry and tool pins

The gateway exposes upstream tools through the existing HTTP tools API and SOC stdio bridge. Upstream names use the form `mcp.<server-id>.<remote-tool-name>`. An agent's effective policy must allow the alias, the target server ID, and the server-derived task. The registry and the agent policy each grant a distinct part of that authorization.

## Configure and review a server

Set `SOC_MCP_ENDPOINTS` on the SOC host or container. Its value is a JSON object mapping registry IDs to fixed endpoints, for example `{"catalog":"https://catalogue.example/mcp"}`. Add the endpoint to the deployment's private routing and TLS configuration. Production uses HTTPS with certificate and hostname verification. Explicit loopback IPs over HTTP are available in local mode for fixtures. Credentials in URLs, redirects, environment proxies, fragments and query strings are rejected by the gateway configuration or transport.

A configured endpoint becomes discoverable only after an owner proposes a descriptor and an independent operator reviews it. The proposal provides the expected MCP `serverInfo.name` and `serverInfo.version`. The registry pins that identity to the fingerprint of the host-configured URL. Proposals are entered from the operator's reviewed copy of the descriptor. The app does not connect to an unreviewed endpoint to populate that form.

```json
{
  "server_id": "catalog",
  "server_name": "company-catalogue",
  "server_version": "1.2.3",
  "expected_version": 0,
  "justification": "Approve the internal catalogue read definition",
  "descriptor": {
    "name": "lookup",
    "description": "Read an item in the internal catalogue.",
    "input_schema": {
      "type": "object",
      "properties": {"sku": {"type": "string", "maxLength": 80}},
      "required": ["sku"],
      "additionalProperties": false
    }
  }
}
```

The owner stages the proposal, a reviewer with `review_policy` approves its exact `candidate_digest`, and an owner publishes it. Production uses the [enrolled subjects and live credential checks from Phase 2.4](parameter-policy.md#production-and-local-operation). Self-review with the same key or subject is rejected. The candidate binds the base version, quarantine generation, endpoint fingerprint, descriptor digest, and operator justification. Competing proposals from an obsolete base return `MCP_PIN_BASE_CHANGED`.

After publication, assign the tool to an agent with an agent policy rule such as `{"kind":"tool","name":"mcp.catalog.lookup","targets":["catalog"],"tasks":["sales"],"require_approval":true}`. The tool's argument schema and phase 2.4 parameter, rate, sequence and taint checks apply to live authorization.

A server ID's approved endpoint and identity are immutable. For a new server version or destination, provision another ID, review its pins and update the agent policies to the new aliases. Removing an endpoint from host configuration and restarting the gateway closes that route at the host boundary.

## API and console

| Route | Access and purpose |
| --- | --- |
| `GET /admin/mcp/registry` | Readers can inspect active pin versions, digests, proposals and quarantine evidence IDs. The Governance console shows the same state. |
| `POST /admin/mcp/pin-changes` | An owner stages a proposal with a justification. Use `expected_version: 0` for the first pin or the active version to replace or release it. |
| `GET /admin/mcp/pin-changes/{change_id}` | Readers inspect the exact proposed descriptor and candidate digest. |
| `POST /admin/mcp/pin-changes/{change_id}/review` | An independent reviewer submits `{"candidate_digest":"…","verdict":"approve"}` or a rejection. |
| `POST /admin/mcp/pin-changes/{change_id}/publish` | An owner publishes the reviewed `candidate_digest`. |
| `GET /v1/tools?session_id=…` | Agents discover their currently allowed, verified tools. Upstream results include the MCP pin stamp. |
| `POST /v1/decisions` and `POST /v1/tools/call` | Existing decision and execution paths. For an MCP decision the target is its server ID. The call gateway derives the target from the trusted alias format. |

The digest is SHA-256 of the UTF-8 bytes of canonical JSON with exactly `name`, `description` and `input_schema`. Object keys are sorted, JSON separators are compact, Unicode escapes are decoded consistently, and arrays preserve order. Server identity and version are bound independently. The bridge adds its `request_id` transport field to advertised schemas and strips it before validating or invoking the pinned schema.

## Drift, claim and output handling

Each MCP probe verifies the approved endpoint, negotiates the supported protocol, checks server identity and version, and reads a bounded `tools/list` inventory. An unapproved tool or server receives no network requests. A mismatched identity stops after initialization and before `tools/list` or `tools/call`. The gateway compares each relevant live descriptor with its reviewed digest. [MCP lifecycle and transports](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle)

If an approved descriptor changes, disappears, or cannot be verified against a valid inventory, the gateway commits a quarantine and its audit event. Transient network failures deny the operation without quarantine. Incident correlation reads the durable `mcp.tool_quarantined` event. Quarantine invalidates old pending decisions, expires their unused approvals and refunds unclaimed reservations in the same transaction. Restoring the original descriptor alone leaves the tool quarantined. Submit an independently reviewed proposal with a justification to publish a new pin version and release it.

Metadata reads occur outside the claim transaction. The claim rechecks the observed pin, validates the normalized arguments against the pinned schema, and binds the pin version and digest to the decision and approval fingerprint. The gateway rechecks the current claim before dispatch and before releasing results. An audit failure denies dispatch. The records of claimed operations and their outcomes remain separate, including when an upstream response is lost or withheld.

| Boundary | Cap |
| --- | --- |
| Initialization and negotiation | 8 KiB reply. One fixed protocol revision, `2025-11-25`. |
| Inventory | 128 KiB per reply and at most 32 tools in a complete, unpaginated result. |
| Descriptor | 1 KiB UTF-8 description and 8 KiB canonical input schema. Schema validation uses the [bounded structural subset](parameter-policy.md#policy-file), plus schema annotations. |
| MCP arguments | 16 KiB canonical JSON with depth 8 and 512 nodes. |
| Results | 32 KiB reply. Text content and structured JSON objects are supported. |
| Wire JSON | Bounded response streaming and a depth-16 check before decoding. Duplicate keys, nonfinite numbers, invalid Unicode, redirects and compressed responses are rejected. |

Description and result scans produce bounded `mcp.metadata_signal` and `mcp.output_signal` evidence. They record matched categories without storing the matching text in the event. Release still follows the claim, DLP and taint rules. Released MCP content contributes `untrusted_external` provenance even when no pattern matches.

## Migration, backup and performance

Migration `0010` adds tenant-scoped server identities, immutable tool version and decision binding rows, the current pin and quarantine state, and reviewed proposals. It keeps historical v1 journal inputs and golden fixtures intact. The sensitive-column inventory covers stored descriptors, operator subjects, justifications, and internal endpoint metadata.

1. Take a verified WAL backup before deploying the update. Keep the matching pre-upgrade app for recovery.
2. Apply the migration and run `python scripts/verify_audit.py --db data/soc.sqlite3` against the upgraded data.
3. Verify a fresh WAL snapshot and a separate restore. Compare journal head, sequence, version and records. Confirm that a quarantined tool remains blocked and an old approval cannot be used after restore.
4. To change a pin, publish another reviewed version. To reverse the schema upgrade, restore the verified pre-upgrade backup into a new data path with the matching pre-upgrade app. Retain the newer database and audit evidence for actions after the backup time.

Validators cache immutable schema bytes against their digest. Live descriptor hashing runs once per probe. The ordinary built-in tool and model paths avoid MCP store and transport calls. The benchmark runs the registered MCP tool through the real gateway with a local transport fixture and checks every durable claim's pin. Use `python scripts/benchmark_gateway.py --strict --mcp` with optional `--shadow`. See the [performance budget](performance-budget.md).

## Limits

- An endpoint can change tool behavior behind an unchanged descriptor, or change metadata after a probe and before or during execution. Descriptor pins provide metadata integrity and approval binding within the gateway. They neither attest to behavior nor freeze the upstream implementation.
- Server identity verification relies on the fixed host configuration, TLS peer verification and the server's negotiated name and version. Upstream credentials, client certificates, session-based transports, SSE and arbitrary remote tool output formats are outside this adapter's supported surface.
- Policy-file dry runs count historical MCP arguments as unavailable. A live MCP proof is required before MCP authorization.
- The adapter uses stateless JSON Streamable HTTP. It rejects stateful session IDs and paginated catalogs. The existing stdio bridge remains the agent-facing interface.
- Injection scanning is heuristic triage evidence. Undetected instructions and benign pattern matches are both possible. Operators should treat tool descriptions and results as untrusted content.
- Host egress isolation and DNS trust remain deployment controls. A restored database must be paired with the same approved host endpoint configuration before it can dispatch MCP tools.
