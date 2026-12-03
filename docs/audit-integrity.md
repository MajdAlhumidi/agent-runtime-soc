# Local audit integrity

In **Security Posture**, select **Verify full journal**. A successful scan
reports the number of checked events and the checkpoint head. On failure,
record the reason and the first inconsistent sequence if available. Preserve
the database and its WAL files for investigation. A confirmed inconsistency
blocks protected writes in the running service, and startup checks the journal
before accepting traffic.

To verify a live database or backup from the repository root, run the CLI with
the project's Python environment and local file access.

```sh
python scripts/verify_audit.py --db data/soc.sqlite3
```

The CLI opens a read-only SQLite snapshot, prints a JSON report, and exits `0`
for a verified journal or `1` for verification failure. Its report contains
integrity metadata without event payloads. It can verify backups with legacy
hashes before the schema is upgraded. Use the console or administrator API to
check a running service and apply its write latch on failure. For an encrypted
restore, supply `--key-dir` or `SOC_DATA_KEY_DIR` for the snapshot's wrapping
keys. See the [encryption and restore guide](encryption-at-rest.md).

## API

`GET /admin/audit/verify` requires an active operator credential with the
`read` capability. Owners, analysts, responders, and viewers can verify the
journal. Agent credentials and session issuers cannot use this endpoint. Use
the server's `/docs` or `/openapi.json` for the route definition.

The endpoint retains HTTP `200` for a completed scan. Check `status` in the
JSON body even when the HTTP request succeeds.

| Field | Meaning |
| --- | --- |
| `status`, `reason_code` | `verified` or `failed`, with a local reason code. |
| `checked_events` | Number of records validated before the scan completed or stopped. |
| `baseline_seq`, `last_seq`, `head_digest` | The baseline and head advertised by the local checkpoint. |
| `first_inconsistent_seq` | Earliest inconsistent sequence found, or `null` if the journal verified or the failure cannot be assigned to a record. |
| `chain_id`, `canonical_versions` | The local chain ID and the canonical versions observed in validated rows. An empty journal has no observed versions. |
| `scope`, `verified_at` | Local unanchored scope and Unix timestamp for the scan. |
| `writes_blocked` | Whether this service instance has latched protected writes off. Applies to the API. |

The endpoint scans a read-only snapshot. A failed scan can latch protected
writes off in the process. Investigate the reported sequence and verify the
recovery copy before restart.

## Canonical serialization

When an event is appended, the storage repository binds the server-derived
`tenant_id` and uses the local `default` chain. The journal row, its integrity
record and the updated checkpoint commit together in the existing SQLite WAL
`BEGIN IMMEDIATE` transaction. The gateway continues to check the tail before
append. Full scans run separately from normal gateway requests.

Migration `0005` labels prior integrity rows `canonical_version = 0`. Version
`0` retains the historical SHA-256 input with `chain_version: 1`, `previous`,
and `record` in the envelope. This preserves the bytes originally hashed,
including the payload text and the original field set. The `chain_version`
value in that envelope predates the explicit `canonical_version` column.

New rows use `canonical_version = 1`. The outer JSON object has exactly
`canonical_version`, `chain_id`, `tenant_id`, `previous_digest`, and `record`.
The record has exactly `seq`, `event_id`, `dedup_key`, `occurred_at`,
`event_type`, `agent_id`, `session_id`, `decision_id`, and `payload`. The
previous digest is lower-case hexadecimal. The first event uses 64 zeroes.
SQL nulls are JSON `null`. The sequence is a JSON integer and the timestamp
is a JSON number. The serializer sorts keys, omits spaces around separators,
keeps non-ASCII characters unescaped, and preserves their code points. SHA-256
receives the UTF-8 bytes from the opening `{` through the closing `}`.

`payload` is the exact safe JSON text persisted at ingestion, represented as a
string inside the record. Changing whitespace, Unicode, or field values in
that stored text changes the hash. Apply future DLP to new events before
append and to display copies of historical events. Field encryption and key
rotation must recover the same logical values before verification, so random
encryption metadata stays outside the canonical input. Future versions must
retain verifier support for previous formats and their frozen test fixtures.

## Upgrade, backup, and rollback

Quiesce writers and use the [SQLite migration and recovery guide](storage-migrations.md)
to take a verified WAL snapshot before upgrading. Use different paths for the
live database and each protected snapshot. For example, from a shell with the
project's Python dependencies installed:

```sh
python scripts/backup_sqlite.py --db data/soc.sqlite3 \
  --output /restricted/backups/soc-before-0005.sqlite3 --require-journal
python scripts/verify_audit.py --db /restricted/backups/soc-before-0005.sqlite3
```

Record the snapshot's `checked_events`, `last_seq`, and `head_digest`. Stop
the previous application before starting the new writer. Migration `0005`
adds chain metadata and stores the first expected v1 sequence, taking the
historical allocation high-water mark into account. It validates the journal
before and after the schema change. Compare the journal metadata with the
snapshot before you resume writers. After an authorized event is recorded,
verify that the journal reports v1 and any retained legacy rows.

To verify recovery of an upgraded database with both versions, take an online
snapshot while the upgraded service is running and verify a restore in an
empty private directory. The backup tool checks SQLite integrity, foreign
keys, and the journal before publishing the file.

```sh
python scripts/backup_sqlite.py --db data/soc.sqlite3 \
  --output /restricted/backups/soc-after-0005.sqlite3 --require-journal
restore_dir="$(mktemp -d)"
install -m 0600 /restricted/backups/soc-after-0005.sqlite3 "$restore_dir/soc.sqlite3"
python scripts/verify_audit.py --db "$restore_dir/soc.sqlite3"
```

Compare the restored report with the backup tool's JSON verification output
from `python scripts/backup_sqlite.py --db /restricted/backups/soc-after-0005.sqlite3 --verify-only`.
Run the upgraded application on the isolated restore to test readiness. For
rollback, stop the upgraded writer and restore the verified **pre-upgrade**
snapshot into a separate clean directory before starting the matching older
application. Preserve the upgraded database for reconciling events recorded
after that snapshot.

## Limits

- The verifier checks local consistency. A database writer who can recreate
  the entire chain and local checkpoint, or restore an older self-consistent
  copy, can produce a locally valid result. Phase 3.4 plans signed checkpoints
  and independent storage to address this limit.
- The verifier detects modifications, reordering and deletion that conflict
  with retained journal metadata. It can locate a missing v1 sequence even
  when its event and integrity rows are both gone. Legacy allocation gaps are
  legal. For a paired deletion in legacy history, there may be evidence of a
  broken link without enough sequence evidence to identify the deleted row.
- A verified chain confirms that the stored evidence is internally consistent.
  Source accuracy and activity outside the gateways require independent
  evidence. Apply the same scrutiny to baselined historical rows.
