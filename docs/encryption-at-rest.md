# Encryption at rest

Phase 2.6 encrypts every non-null field in the SQLite [sensitive column registry](../app/storage/sensitive_columns.py). Request IDs, audit payloads, policy manifests, credential digests, tool pins and approved memory values are among the protected fields. Credential issuance, masking, authorization and the operator API retain their existing contracts.

## Storage format and key custody

Version 1 stores the following bytes in each protected SQLite column.

| Field | Bytes | Purpose |
| --- | ---: | --- |
| Magic and version | 5 | ASCII `SOCE` followed by `0x01` |
| Data key generation | 16 | Random identifier scoped through the tenant key record |
| Equality token | 32 | HMAC-SHA-256 for registered lookup fields, zero bytes for other fields |
| Nonce | 12 | Fresh cryptographically random nonce per write |
| Ciphertext and authentication tag | Variable + 16 | AES-256-GCM over the original UTF-8 value |

The authenticated data includes the envelope header and a canonical JSON array identifying the format, tenant, table and column. The equality HMAC uses an independent random key and binds the tenant and field. SQLite expression indexes compare these tokens and retain tenant-scoped uniqueness for idempotency, quotas, memory keys and other existing lookups. Plaintext projections are available to the repository only on a connection with the authenticated decrypt function. Writes reject unsealed values at the SQLite boundary. SQL `NULL` represents an absent value.

Migration `0011` stores each tenant's wrapped data and equality keys in `storage_keys`, with a wrapping format version, KEK ID and data generation. The local provider wraps the two random keys with AES-256-GCM and authenticates their version, generation and tenant. The `KeyProvider` interface accepts a wrapping key ID, input bytes and AAD. An operator-owned launcher can supply an external provider through `create_app(settings, key_provider=...)`. External adapters must authenticate the supplied context and keep KEK material in their KMS. Backup verification and key maintenance expose the same provider injection points to operator code. The shipped CLI uses the local provider.

Set `SOC_DATA_KEY_DIR` to the service account's private directory. The native default is `<db-path>.keys`. Compose defaults to `/app/data/soc.sqlite3.keys` in the persistent service volume. For another container path, mount the corresponding private directory. On POSIX, use a directory accessible only to the service account and files with mode `0600`. On Windows, provision the directory with a restricted inherited ACL. The key directory must support atomic hard-link creation for local key provisioning. Set `SOC_DATA_KEY_ID` to select the bootstrap KEK version for a new or legacy database. The default is `local-1`. An encrypted database always uses its stored wrapping key IDs.

The process caches up to 64 tenant keysets and reads one wrapped key record per tenant per SQLite transaction when a protected field is accessed. Unwrapping occurs when the tenant enters the cache or its authenticated key metadata changes. Existing read snapshots can finish with their prior generation while new transactions see the committed rotation. No per-request key derivation or local key-file reads are required for cached generations. Each worker reuses up to four idle read-only connections and four idle write connections. Every lease ends its snapshot and clears transaction-local key state before returning the connection. Writes retain full synchronous commits.

## Upgrade and rollback

1. Make a journal-verified pre-upgrade SQLite backup and record its `head_digest`, `last_seq` and `checked_events`. Quiesce old writers before applying migration `0011`.
2. Set the key location and run the backfill command below or start the upgraded service. The migration verifies the old and new logical journal in the same transaction, builds the equality indexes, checks foreign keys and commits the migration ledger with the encrypted rows.
3. The backfill commits a cleanup marker before compacting SQLite and truncating the WAL. If cleanup is interrupted or blocked by an old reader, close the reader and rerun `backfill`. Startup and backup verification require completed cleanup.
4. Verify the new database with `verify_audit.py` and `/admin/audit/verify`. Compare the recorded digest, sequence and count before dispatching fresh work. Validate a new encrypted WAL backup in a separate directory before relying on it.

```sh
python scripts/backup_sqlite.py --db data/soc.sqlite3 \
  --output /restricted/backups/soc-before-0011.sqlite3 --require-journal
python scripts/rotate_data_keys.py --db data/soc.sqlite3 --key-dir /restricted/soc-keys backfill
python scripts/verify_audit.py --db data/soc.sqlite3 --key-dir /restricted/soc-keys
```

Allow disk space for the backup, backfill transaction, WAL and compaction. Roll back an upgrade by restoring the verified pre-migration snapshot into a separate database and starting the previous service against that copy. An older writer cannot read the encrypted format. Account for any writes after the snapshot when selecting a recovery point.

## Rotate and restore

`rewrap` moves existing keysets under a different KEK. `reencrypt` creates a fresh data key and equality key per tenant, then replaces the protected envelopes and lookup tokens. Both modes run in one SQLite write transaction. They verify the journal before and after, record an operation ID and commit only after the new wrapping metadata is usable. The operation ID and parameters are stable across retries. Repeating a committed operation leaves the active generation as it is. A crash before commit rolls back the changes, and the same command resumes from the previous committed state.

```sh
python scripts/rotate_data_keys.py --db data/soc.sqlite3 --key-dir /restricted/soc-keys \
  rewrap --to-key local-2 --operation-id wrap-2026-12 --create-key
python scripts/rotate_data_keys.py --db data/soc.sqlite3 --key-dir /restricted/soc-keys \
  reencrypt --to-key local-3 --operation-id data-2026-12 --create-key
```

`--create-key` stages a new local wrapping key if its ID is absent. An existing version is reused and is never overwritten. Use a new ID for a new KEK. A required key that is missing, has incorrect bytes or fails authentication blocks startup, rotation or verification. Use the same operation ID after restoring access or correcting custody. Run large rotations during a maintenance window because SQLite holds its write lock through the rewrite.

WAL backup copies the encrypted SQLite snapshot. Verify it by supplying its KEK directory or provider separately. Keep each KEK available for as long as any retained snapshot requires it. A pre-rotation backup keeps its original wrapping-key version even after the live DB rotates.

```sh
python scripts/backup_sqlite.py --db data/soc.sqlite3 --key-dir /restricted/soc-keys \
  --output /restricted/backups/soc-rotated.sqlite3 --require-journal
install -m 0600 /restricted/backups/soc-rotated.sqlite3 /restricted/restore/soc.sqlite3
python scripts/verify_audit.py --db /restricted/restore/soc.sqlite3 --key-dir /restricted/soc-keys
```

Start the restore with `SOC_DB_PATH` and `SOC_DATA_KEY_DIR` set to the isolated paths. Check readiness, `/admin/audit/verify` and a representative protected workflow. The API and CLI hash the same authenticated logical fields, including the historical JSON whitespace. Audit versions 0 and 1 and the frozen v1 fixture digests are unchanged.

## Limits

- A plaintext backup taken before migration `0011` remains plaintext. Apply a separate retention and secure disposal policy to pre-upgrade backups, volume snapshots and retired media. SQLite compaction and WAL truncation do not erase historical filesystem copies or unallocated device blocks.
- Decrypted values and cached keys exist in the server process during runtime. Protect process memory, crash dumps and host access. Restart workers when retiring key custody or clearing already-cached keys.
- The local provider shares host custody with SQLite. A stolen DB or backup requires the corresponding KEK, but host compromise can expose both. An independently administered external KMS can separate custody.
- Physical field names, row counts, lengths and equality within an indexed field remain observable. AAD detects changes to the field context and ciphertext. Same-column, same-tenant swaps across rows are beyond that AAD binding. The audit chain detects changes to its canonical event records, with the local trust limits described in the [audit guide](audit-integrity.md).
- This release protects the registered fields. Other SQLite metadata, authorized views and API responses remain subject to their own access controls and redaction rules.
