# SQLite storage and migration

## Storage contract

FastAPI routes and domain services use `Database.read_store()` and
`Database.write_store()`. Each call yields a transaction-scoped repository
that binds the server's `default` tenant to named operations in
[app/storage/statements.py](../app/storage/statements.py). Read transactions
enable SQLite `query_only`. Writes retain WAL, `BEGIN IMMEDIATE` and the
original fail-closed commit handling. Authorization records the decision,
budget reservation, idempotency binding, approval consumption and audit
entry within that write. Adapter outcomes keep their existing separate
commit boundary.

| Ownership | Data |
| --- | --- |
| Installation | `schema_migrations` records each installed version, name and time. Bootstrap and upstream settings come from host configuration. |
| Default tenant | Agents, agent and operator credentials, issuer scopes, policies and drafts, sessions, approvals, decisions, outcomes, events and audit state, incidents and evidence, memory, detector state, response rules and actions, policy shadow selections, credential references, and the synthetic catalogue and its executions. |

Domain tables all carry `tenant_id TEXT NOT NULL DEFAULT 'default'`.
The leading column of each primary, unique and foreign key is `tenant_id`.
Request uniqueness is `(tenant_id, agent_id, session_id, request_id)`.
Conversation-scoped idempotency still checks earlier leases within the same
tenant. Use a repository operation for new reads and writes, and register
sensitive fields in [app/storage/sensitive_columns.py](../app/storage/sensitive_columns.py).
This deployment serves one tenant.

### API compatibility

`/v1`, `/admin`, agent and operator credentials, and storage-backed response
fields keep their existing contracts. The server fixes tenant scope before
executing any query. Requests have no tenant selector. `GET /health` keeps
its existing `schema_version` field. Inspect the migration ledger for storage
versions. Event cursors and verification fields retain their historical values.

## Upgrade an existing deployment

1. Drain agent activity and stop session issuance. Make an online verified
   snapshot of the full SQLite database while the old service is still up.
   For Docker, use the same `/app/data/soc.sqlite3` path and backup command
   as the [deployment guide](../README.md#linux-with-docker-compose).
   Keep the snapshot outside the active database directory.

   ```sh
   python scripts/backup_sqlite.py --db data/soc.sqlite3 \
     --output /restricted/backups/soc-before-0002.sqlite3 --require-journal
   python scripts/backup_sqlite.py --db /restricted/backups/soc-before-0002.sqlite3 --verify-only
   ```

2. Record the verified snapshot's `head_digest`, `last_seq` and
   `checked_events`. Stop all old writers before starting the new process.
   Plan space for the backup, a second copy of the domain data while tables
   rebuild, and WAL growth. Large histories also take time to scan and hash.
3. Start the new process on the selected database. Startup applies pending
   versions in a single write transaction and starts the API after
   verification. `0001` establishes the versionless V2 schema and baselines
   V1 event rows if the journal is absent. `0002` copies all legacy columns
   and rowids into tenant-owned tables, recreates indexes, and compares
   every original table's row count and SHA-256 checksum. The runner
   disables SQLite foreign-key enforcement before the transaction, checks
   all foreign keys before commit, and restores enforcement afterward. See the [shadow policy upgrade](shadow-policy.md#upgrade-and-recovery) for additive migration `0003`, and the [broker upgrade](credential-brokering.md#upgrade-verification-and-recovery) for `0004`.
4. Before resuming writes, check `GET /health`, then compare the snapshot
   values with the operator's `GET /admin/audit/verify` result. Historical
   event order, payload bytes, chain fields and head are preserved.
   The next append respects the legacy SQLite sequence high-water mark.

For migration `0008`, see [sequence history upgrade and recovery](sequence-policy.md#migration-and-recovery).

For migration `0009`, see [immutable policy versions and counter recovery](parameter-policy.md#upgrade-and-recovery).

For migration `0010`, see [MCP registry recovery and journal verification](mcp-registry.md#migration-backup-and-performance).

For migration `0011`, follow the [encrypted backfill and key recovery runbook](encryption-at-rest.md#upgrade-and-rollback).

For migration `0012`, follow the [delegated lease and restore runbook](on-behalf-of-identity.md#migration-and-recovery).

For migration `0013`, follow the [memory upgrade and recovery procedure](memory-security.md#upgrade-and-recovery).

For migration `0014`, follow the [circuit breaker recovery procedure](circuit-breakers.md#storage-performance-and-recovery).

For migration `0015`, verify encrypted inventory metadata, last known ownership and lifecycle, and reviewed policy linkage after restoring. [Agent inventory recovery](agent-inventory.md#upgrade-verification-and-rollback)

For a V1 database without an audit checkpoint, keep a protected copy with
SQLite's online backup API. Before relying on a journal-verified backup,
start the last compatible V2 release on a separate copy to establish the
legacy baseline. The Phase 1.0 runtime also accepts supported V1 layouts.

## Verify recovery and roll back

Restore into a fresh directory so stale database WAL and shared-memory
files cannot be associated with the restored file. Check the copy before
starting the matching binary on it.

```sh
restore_dir="$(mktemp -d)"
install -m 0600 /restricted/backups/soc-before-0002.sqlite3 "$restore_dir/soc.sqlite3"
python scripts/backup_sqlite.py --db "$restore_dir/soc.sqlite3" --verify-only
```

For a rollback after a successful migration, stop the new writer and point
the previous deployment at the verified pre-upgrade restore. Check readiness
and the saved audit values in isolation before switching traffic. Preserve
the upgraded database separately for reconciliation of any operations after
the snapshot. A failed migration leaves the original tables and ledger
intact. Check its operations error before retrying.

The [migration tests](../tests/test_storage_migrations.py) restore both a
pre-upgrade copy and an upgraded snapshot. They compare all legacy columns,
verify a digest frozen on the previous runtime, and check restored session
reuse, spent budget, consumed approval, confirmed execution and subsequent
journal appends.
