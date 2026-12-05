# Circuit breakers

Phase 2.7c adds opt-in circuit rules to each immutable agent policy version.
The gateway evaluates the rules deterministically before charging budget,
consuming an approval, or dispatching. New policies can be reviewed and
published through the existing governance workflow. Existing manifests
without a breaker list retain their serialized policy digest.

## Policy example

These are top-level manifest fields. Include the tool rules the agent needs
and publish the exact candidate through the applicable review flow.

```json
{
  "schema_version": 1,
  "rules": [
    {"kind": "tool", "name": "catalog_lookup", "targets": ["SKU-100"], "tasks": ["sales"]}
  ],
  "circuit_breakers": [
    {
      "id": "catalogue-retries",
      "detector": "loop",
      "scope": "tool",
      "tool_name": "catalog_lookup",
      "loop_match": "identical",
      "action": "throttle",
      "threshold": 8,
      "window_seconds": 30,
      "cooldown_seconds": 60
    }
  ]
}
```

At most six breakers are evaluated in rule-ID order. The first matching
rule supplies the containment. Thresholds are inclusive. A window may
cover 1 through 300 seconds. Throttles expire after an explicit cooldown
of 1 through 3,600 seconds. A freeze requires authorized release. The
optional tool selector limits which actions can trigger a rule.

| Detector | Observations |
| --- | --- |
| `loop` | The same normalized action, all calls for the operation, or recorded failures for the operation. Choose `identical`, `operation`, or `failures` with `loop_match`. |
| `cost_velocity` | Prior charged units plus the proposed charge within the selected scope. A reservation contributes once. The rate measures gross budget charges, including reservations that are later refunded. |
| `behavioral_drift` | Denial or failure rate against the agent's previous completed minute buckets. Set `drift_metric` to `denials` or `failures`. The recent bad count must reach `threshold` and the rate must reach `drift_ratio` times the historical rate after `minimum_baseline` observations. |

Policy denials and failures are derived from durable gateway decisions and
outcomes. Repeat delivery of the same request ID does not add a new sample.
Window reads are limited to 513 rows, including one overflow sentinel. A
window overflow triggers containment within the rule's scope. Prior
observations at or before the last trip for the same scope and rule ID
are excluded from a new trial. Baselines retain up to an hour of completed
minute aggregates. Shadow candidates evaluate matching rules against
the same observations and emit `policy.shadow_evaluated` evidence. Candidate
results cannot change effective authorization or containment. Historical
policy-file dry runs report unavailable circuit context when a faithful
window cannot be reconstructed.

## Containment and release

| Scope | Which calls are blocked |
| --- | --- |
| `tool` | The named tool for that agent and lease or bound conversation |
| `session` | All protected operations for the selected lease or bound conversation |
| `agent` | Protected operations across that agent's sessions |

Session freezes use the scoped kill switch. A frozen conversation rejects
rollover and blocked gateway calls with `409 SESSION_FROZEN`. A release
closes an expired lease and lets the issuer renew the conversation. Tool
and agent freezes return `CIRCUIT_BREAKER_FROZEN` denials. Active throttles
return `CIRCUIT_BREAKER_THROTTLED` denials. The gateway rechecks active
containment before dispatch and before releasing replayed results.

The **Agents** screen shows active scope, the trigger's policy version,
trigger evidence, and time left for throttles. A responder or owner can
release a blocker by supplying a printable justification of up to 240
characters. Use `GET /admin/circuit-breakers` to inspect current state and
`POST /admin/circuit-breakers/{breaker_id}/release` with a JSON
`justification` to release it. A session breaker can also be released
through `POST /admin/sessions/{session_id}/state` with
`{"state":"active","justification":"<reason>"}`.
The existing manual session control accepts an optional justification
and retains its service reason code and operator attribution.

## Storage, performance, and recovery

Migration `0014` adds tenant-scoped counter deltas, minute baselines, and
containment state. The trigger audit event and state change commit together
in the same write transaction. A commit failure denies dispatch, rolls back
both, and emits an independent operations alert. Scope and action fingerprint
fields use the existing AES-256-GCM storage registry. Operator justification
is stored in the encrypted audit payload. Event payloads include bounded
counts and opaque linkage. Canonical v1 hashing continues to verify all
historical events and the frozen fixtures.

The indexed containment check is a single lookup on the claim path.
Agents with configured rules or a breaker candidate also maintain
observations. Run `python scripts/benchmark_gateway.py --strict --breakers`
with and without `--shadow` to measure the enabled paths against the 65 ms
p95 ceiling.

Take a verified online WAL backup and retain its matching wrapping keys
before upgrading. Verify the restored audit chain with
`python scripts/verify_audit.py`, verify live scope state, and exercise
re-encryption on a copy. For runtime rollback, stop the writer and restore
the matching pre-`0014` snapshot into an isolated directory. Reconcile
subsequent activity separately. [Storage and restore procedure](storage-migrations.md)

## Limits

- Drift detection has a cold start until enough completed baseline
  observations exist. The baseline can adapt to a sustained change.
- Low-and-slow behavior below the configured windows and thresholds can
  remain outside detection. Exact replay and traffic without a valid
  gateway context are excluded from policy counters.
- Counters and containment use the single-node SQLite store until the
  Phase 3.2 PostgreSQL and HA work. The gateway can block a new dispatch
  or withhold a result, but a remote side effect already in flight may
  complete.
