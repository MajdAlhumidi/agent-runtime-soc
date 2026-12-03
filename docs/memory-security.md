# Memory security

The memory gateway stores short-lived text in the authenticated lease's private
namespace. Its address includes the server's tenant, agent, and session.
Delegated leases also use the issuer and verified subject in the encrypted
namespace. A renewed lease starts with its own entries. The conversation's
existing taint carries forward.

## Issuance and policy

Use `POST /admin/sessions` as an authorized operator or a session issuer.
Production and delegated sessions require a separate memory proof. Local
non-delegated issuers can request the same protection with
`"bind_memory": true`. For OBO memory, add the applicable `memory.read` or
`memory.write` scope to the issuer's grant and the corresponding rule's
`delegated_scopes`. A child grant and its policies must stay within the
parent's authority. The lease response supplies `memory_lease_token` to the
trusted issuer. Pass it to the integration assigned to that lease.

Use the issued proof in `X-SOC-Memory-Lease` with the agent's existing
authorization header. The proof is bound to the tenant, agent, and specific
lease. A rollover inherits the requirement and issues a proof for the new
lease. When reusing an active protected session the issuer receives its current
proof. The server derives it under a separate HMAC key from the bootstrap
secret. Include the matching bootstrap configuration in disaster recovery
and reissue proofs after changing that secret.

| API operation | Policy name | Delegated scope | Request fields beyond the common fields |
| --- | --- | --- | --- |
| `POST /v1/memory/read` | `memory_read` | `memory.read` | None |
| `POST /v1/memory/write` | `memory_write` | `memory.write` | Text `value`, optional integer `ttl_seconds`, optional `if_revision`, optional advisory `provenance` |
| `POST /v1/memory/delete` | `memory_delete` | `memory.write` | Required `if_revision` |

Each request includes `session_id`, `request_id` and `key`. The policy
target is `demo_memory`. Delete requires its own explicit rule. Values are
limited to 4,096 characters. The runtime SDK uses these same endpoints.

```python
from runtime_sdk.client import RuntimeClient

with RuntimeClient(base_url=soc_url, agent_token=agent_token,
                   session_id=lease["session_id"],
                   memory_lease_token=lease.get("memory_lease_token")) as runtime:
    write = runtime.write_memory("order-note", "Delivery window confirmed", ttl_seconds=3600)
    if write["outcome"] and write["outcome"]["status"] == "SUCCEEDED":
        runtime.delete_memory("order-note", if_revision=write["result"]["revision"])
```

## Lifetime and evidence

TTL defaults to 24 hours and accepts 1 through 604,800 seconds. Absolute
expiry is derived from the write time. Reads check it inside the transaction
before opening the ciphertext. Successful writes remove up to 32 expired
entries in the same namespace. To refresh a live entry conditionally, supply
its current `revision` as `if_revision` on a write. Each successful write
gets a fresh revision. A stale refresh or delete returns
`MEMORY_REVISION_CONFLICT`, including when a concurrent change has removed
the prior revision. Use a new request ID for a new operation. A replay
returns the committed outcome and metadata without returning the payload.

The gateway derives provenance from the real claim and agent credential.
Write attribution includes the source decision, writing actor and session,
and trust flags. The revision also binds the value to its memory address.
`provenance` supplied in the request is advisory. A released read commits
Phase 2.2 `untrusted_external` and `sensitive` taint before returning the
value. Existing outbound policy then applies the lethal-trifecta guard.
Shadow policy evaluates candidate rules using the same delegation and taint
context. It has no authority over the operation or its stored data.

Read and write scans emit `memory.poisoning_signal` for bounded patterns
such as instruction overrides and role markers. Operators can review the
signal under **Incidents** and follow its session, provenance and source
decision in the journal. Evidence carries signal codes and opaque
references. The payload, key, and delegated subject stay outside audit
records and exports. Policy and DLP still govern each operation.

## Upgrade and recovery

Take a verified online WAL backup before applying migration `0013`. For
an active production conversation, the issuer can reuse the existing session
to obtain its proof. Issue a fresh lease for integrations that previously used
unbound sessions without a conversation ID. The
migration adds TTL and encrypted write attribution to existing
`memory_entries`, a lease flag to `sessions`, and an expiry index. Older
entries retain their lease and provenance ID. Their expiry uses the existing
write timestamp and the 24-hour default. Their missing write attribution
is treated as legacy untrusted data.

The Phase 2.6 registry and SQLite write guards cover the namespace, item key,
value, and attribution using AES-256-GCM. Test a raw SQLite inspection and
journal verification after rotating keys on a restored copy. Preserve the
matching key directory separately and keep the saved event count and audit
head with the backup. Restore into an isolated directory and verify the
snapshot with `python scripts/verify_audit.py` and the matching key provider.
For deployment rollback, stop the new writer and restore the pre-upgrade
snapshot using its runtime and keys. Preserve the upgraded database for
reconciliation. The canonical v1 format and existing audit rows are unchanged
by the migration. [Storage and restore procedure](storage-migrations.md)

## Performance verification

Run `python scripts/benchmark_gateway.py --strict --memory` with and
without `--shadow`. Each sample uses an authenticated delegated lease
and exercises the encrypted write and read paths. The workload reports the
slower operation's p95 against the 65 ms ceiling. Indexed lookups and
expiry checks bound the rows processed on reads and lazy cleanup.

## Limits

- Enforcement covers memory routed through the gateway or SDK. External
  vector stores and unmanaged scratchpads are outside that boundary.
- Injection signals support triage and can miss semantic, obfuscated, or
  multi-turn poisoning. Treat released memory as untrusted data.
- Local, unbound, non-OBO callers retain the agent-key and lease-ID contract.
  The caller with both identifiers can access the selected lease if its policy
  allows memory. Use production mode or `bind_memory` for separate callers
  sharing an agent key.
- Expiry ends gateway access at read time. Physical cleanup is opportunistic
  within an active namespace. Inactive leases and backups can retain
  encrypted entries subject to storage retention and key custody.
