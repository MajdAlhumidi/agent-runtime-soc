# Sequence policies

Sequence policy evaluates recent gateway steps before the core grants or claims
an operation. Add a `sequence_policy` to an action in **Policy Governance**.
The action still needs an effective rule matching its kind, name, target and
approved task. The same policy schema is available in `/openapi.json` for agent
registration, direct policy updates and policy drafts.

The following rule restricts outbound model calls after a catalogue read and a
subsequent memory read. It also requests approval after three recorded denials
or failed executions. Use the model name configured on your installation.

```json
{
  "kind": "llm",
  "name": "chat_completions",
  "targets": ["your-configured-model"],
  "tasks": ["sales"],
  "sequence_policy": {
    "schema_version": 1,
    "predicates": [
      {
        "predicate": "ordered",
        "steps": ["catalogue_read", "memory_read"],
        "window_seconds": 120,
        "effect": "deny"
      },
      {
        "predicate": "count",
        "steps": ["denied", "failed"],
        "at_least": 3,
        "window_seconds": 60,
        "effect": "require_approval"
      }
    ]
  }
}
```

| Step | Server evidence |
| --- | --- |
| `claimed` | A committed execution claim. Evaluations that only reserve budget and duplicate replays add no claims. |
| `denied` | A durable terminal policy denial for an identified lease and request. Authentication failures, invalid or unbound requests, `SESSION_NOT_ACTIVE` denials and operator rejections are excluded. |
| `failed` | A committed gateway outcome of `FAILED` or `UNKNOWN`. A request in flight with an unknown eventual result has no outcome yet. |
| `catalogue_read` | A successful, released read from the synthetic catalogue or the brokered store catalogue. |
| `memory_read` | A successful, released read from protected memory. |
| `sensitive_access` | A released protected memory read or a released gateway result with DLP redaction. |

Each rule supports one to four predicates, with an inclusive window between
1 and 900 seconds. `ordered` matches one to three distinct journal events in
journal order, with intervening events allowed. The action being evaluated is
the final, implicit step. `count` counts a journal event once if it has any
of the selected steps. Its threshold is 1 to 64 events. A single memory read
can carry both `memory_read` and `sensitive_access`.

The core queries at most 65 rows. It evaluates at most 64, so each policy
can inspect at most 256 event/predicate pairs. If the 65th row is inside a
predicate's window, the action fails closed with `SEQUENCE_HISTORY_LIMIT`.
An effective sequence denial returns `SEQUENCE_POLICY_DENIED` and prevents
dispatch and charging. Other guards may deny earlier. If both a denial and an
approval apply, the denial wins.

## Claims, review, and Shadow

The core derives the tenant, agent and scope from the authenticated lease.
History follows a bound conversation through lease renewal and restart. A
separate conversation or an unbound lease has independent history. The
claim, budget charge, approval consumption and journal append commit together
in `BEGIN IMMEDIATE`. Later claim transactions can see earlier claims even
while those gateway calls are still running. Use `claimed` for limits that
need to count work in progress.

`SEQUENCE_APPROVAL_REQUIRED` appears in review and decision evidence. The
review is bound to the immutable decision and its digest of the matched
journal sequences. The core validates the binding when the operator grants
approval and again before the gateway claims it. A changed or expired match
requires a new request ID. An old grant remains unconsumed, and an unused
reservation is refunded. The existing action fingerprint and policy, DLP and
taint checks still apply.

Use the governance rule diff to review predicates and select a candidate for
Shadow. The effective and candidate rules use the same pre-claim snapshot.
The existing Shadow Report records `would_deny` and `would_require_approval`
in JSON and CSV. Promotion still requires independent review and an audited
operator justification. See the [Shadow workflow](shadow-policy.md).

## Migration and recovery

`0008` adds history metadata on existing events and a binding on decisions.
The partial `events_sequence_window` index covers tenant, agent, scope,
time, sequence ID and step flags. The migration backfills recognized
gateway steps from retained server events and their bound leases. It leaves
historical event payloads, sequence IDs, and v0/v1 hashes intact. The
scope and binding columns are in the sensitive-column registry.

Before upgrading, verify an online WAL snapshot and its audit head. The
backfill runs at startup. Allow a maintenance window sized for the retained
event history. After upgrading, compare the audit
head before resuming writes and take a second snapshot for a restore drill.

```sh
python scripts/backup_sqlite.py --db data/soc.sqlite3 --output /restricted/backups/soc-before-0008.sqlite3 --require-journal
python scripts/verify_audit.py --db /restricted/backups/soc-before-0008.sqlite3
```

On a restored upgraded copy, verify the journal, the migration ledger and a
rule that depends on history from a previous lease. For rollback, stop the
new writer, preserve the upgraded database and WAL, then restore the
pre-upgrade snapshot into a fresh directory and run the `0007` release. The
old release cannot enforce the v1 sequence rules. Follow the
[storage recovery procedure](storage-migrations.md#verify-recovery-and-roll-back).

## Limits

- The service can correlate gateway steps in the configured window. Calls made
  outside the gateways and slow activity spread across separate conversations
  can be missed. SDK observation reports do not establish a sequence step.
- Past events expire from enforcement after at most 900 seconds. A busy scope
  can hit the fail-closed cap. Size windows using the Shadow report and review
  recent volume before promoting a high-throughput rule.
- A failure counts once its outcome commits. Enforcement of a new condition
  cannot cancel a previously committed claim or retract a dispatched call.
- Backfill depends on retained and recognizable server events. The audit chain
  verifies canonical events. Derived history columns share SQLite's database
  write trust boundary and are not part of the canonical hash.
