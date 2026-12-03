# On-behalf-of identity

Phase 2.7a lets a trusted session issuer or owner bind an end-user subject to an agent lease. The actor remains the authenticated agent. The grant identifies the user the agent acts for and the authority that user delegated.

## Configure tools and resources

Set `SOC_DELEGATION_RESOURCES` in the service's operator-controlled configuration. Each key names one exact tool and normalized SKU. Each value names the resource owner and the scopes the resource accepts. For example, use these synthetic values in a local fixture.

```json
{
  "catalog_lookup:SKU-100": {"end_user_id": "fixture-user-0001", "scopes": ["catalogue.read"]},
  "discount_apply:SKU-100": {"end_user_id": "fixture-user-0001", "scopes": ["catalogue.discount"]}
}
```

Add `delegated_scopes` to the matching `PolicyRule` when publishing the agent policy. The supported tool scopes are listed below.

| Tool | Required scope |
| --- | --- |
| `catalog_lookup` | `catalogue.read` |
| `store_catalog_lookup` | `catalogue.read` |
| `discount_apply` | `catalogue.discount` |

A rule declaring `delegated_scopes` and a resource listed in `SOC_DELEGATION_RESOURCES` each require an OBO lease. Existing rules and resources without OBO configuration retain legacy session behavior. Tool calls use the intersection of the matching rule, user grant, and resource scopes. A mismatch denies before the gateway resolves credentials or dispatches.

## Issue, renew, and revoke

Send the optional `delegation` object to `POST /admin/sessions` using a trusted `session_issuer` key scoped to the agent or an owner key. The issuer authenticates the user upstream and supplies an opaque subject, unique supported scopes, and an expiry expressed as Unix seconds. The service attributes the grant to the authenticated operator. The API also accepts an optional `parent_session_id` inside `delegation` for a trusted cross-agent handoff.

```text
POST /admin/sessions
Authorization: Bearer <trusted issuer key>
```

```json
{
  "agent_id": "fixture-agent-0001",
  "approved_task": "sales",
  "budget_limit": 20,
  "external_conversation_id": "fixture-conversation",
  "reuse_active": true,
  "delegation": {
    "end_user_id": "fixture-user-0001",
    "scopes": ["catalogue.read"],
    "expires_at": 1800000000
  }
}
```

Replace the example expiry with a time within the next seven days. Session and delegation expiries are checked independently. The agent's `GET /v1/context/{session_id}` response exposes `delegation_active` for bound leases. The service keeps the subject, issuer, and scopes in the internal context. Agent request headers carry no delegation authority. Unsupported identity fields in bounded tool arguments are rejected.

Use the same conversation ID, subject, issuer, and parent when renewing a lease. A renewal can narrow scopes, and a narrower grant closes the previous lease even when `reuse_active` is requested. Legacy conversations need a new conversation ID to opt in. An issuer that hands off a grant must have access to both agents. The child inherits the same subject and can use only a subset of the live ancestor grants and matching agent rules. A child expires no later than its parent. A parent approval requirement applies to the child action.

An operator with the response capability can send `POST /admin/sessions/{session_id}/delegation/revoke`. The operation revokes the conversation grant referenced by that lease, including its renewed leases and descendant grants. Expired issuer credentials, revoked issuers, or closed ancestor leases also invalidate the relevant delegation. Rechecks precede approval, external dispatch, result release, and replay.

## Connector and audit behavior

The claim transaction binds the delegated subject, effective scopes, and ancestor policy to the decision using an internal salted digest. Single-use approval consumption uses the bound action fingerprint. The catalogue broker issues a lease limited to the authorized SKU and the read scope. Its connector sends the verified subject and operation scope to the fixed upstream as `X-SOC-Delegated-Subject` and `X-SOC-Delegated-Scope`. Those headers are service-generated.

Shadow Mode evaluates the candidate's scopes against the same live user and resource grants and records its hypothetical verdict in `policy.shadow_evaluated`. Audit events record the delegation status, operator attribution, and reason codes. They omit grant values and internal bindings. Historical dry-runs report delegated evidence as unavailable because the original user and resource grants are not reconstructed for replay.

## Migration and recovery

Take a verified SQLite backup before upgrading. Migration `0012` adds tenant-scoped grant rows, a session marker, and protected decision bindings. Prior journal digests and canonical v1 fixtures verify byte-for-byte. The storage layer encrypts grants and decision bindings with the existing AES-256-GCM envelopes. Grant payloads include their lease and conversation root IDs so authenticated values copied into another record fail validation.

After upgrading, issue a bounded fixture grant, verify its authorization and denial paths, then take an online WAL backup. Restore it into an isolated database with the snapshot's wrapping keys and the intended resource allowlist. Run `python scripts/verify_audit.py --db <restored-db> --key-dir <keys>` and compare the journal head and event count. Verify the restored decision path, including revocation. A pre-upgrade verified snapshot is the rollback point for the earlier service version. See [encrypted SQLite recovery](encryption-at-rest.md).

## Limits

- End-user identity assurance depends on the trusted issuer authenticating the subject and issuing scopes truthfully. The issuer carries responsibility for upstream login, consent, revocation notifications, and the meaning of subject identifiers.
- Host operators must maintain accurate ownership in the resource allowlist. A downstream connector holding broader technical credentials must enforce the same subject-to-resource ownership and treat the OBO headers as claims from the authenticated SOC service. Use protected deployment configuration for the allowlist.
- Delegation currently covers catalogue tools. MCP, inference, and memory require their own verified resource boundaries. Handoffs are limited to four grants including the current lease. A child cannot execute a tool under a parent's stateful sequence or quota rule because those counters do not track descendant executions.
- Revocation is checked before dispatch and release. A request already sent to an external service may still complete there.
