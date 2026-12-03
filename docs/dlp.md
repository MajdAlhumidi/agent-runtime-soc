# Data loss prevention and redaction

Open **Security Posture → Data protection policy** to review the current
DLP policy. Owners can select a per-class action and publish a new version.
The active version applies across the tenant's protected adapters. Operators
with read capability can inspect the policy. Publishing requires owner access.

| Class | Policy key | What the scanner checks | Initial action |
| --- | --- | --- | --- |
| API keys | `api_key` | Recognized key prefixes or labeled values | Block |
| Bearer credentials | `bearer_credential` | Bearer label followed by credential-shaped material | Block |
| Service tokens | `service_token` | Recognized service-token formats or labels | Block |
| Private keys | `private_key` | PEM private-key markers and protected key content | Block |
| Payment cards | `payment_card` | Bounded digit sequences that pass Luhn validation | Mask |
| IBANs | `iban` | Allowed country and length, format, and mod-97 checksum | Mask |
| Email addresses | `email` | Bounded address syntax | Mask |
| Phone numbers | `phone` | Recognizable international, punctuated, or labeled phone formats | Mask |

SOC credential shapes, exact configured or leased secrets, and scans that
reach a safety limit always block execution or release. These cases have no
editable rule. When several classes match, the strongest action wins.

| Action | Input | Output |
| --- | --- | --- |
| `mask` | The adapter receives the sanitized, validated payload. | The caller receives the sanitized result. |
| `block` | The gateway denies the request before dispatch or memory storage. | The gateway withholds the result. |
| `require_approval` | Review applies to the sanitized operation. Only the version-bound, approved operation may execute. | The gateway withholds the result and discards the raw content. |

Structured selectors such as request IDs, model names, and tool targets
must remain valid and preserve their routing. A detected sensitive selector
or a transformed payload that fails adapter validation is denied. The
existing agent policy must independently allow the operation. DLP and human
review cannot authorize a tool, target, or task outside that policy.

## API and approval binding

`GET /admin/dlp-policy` returns the active `version` and `actions` object to
an authorized reader. To publish from a client, use `PUT /admin/dlp-policy`
with an owner credential and the version from the GET result. Submit all
eight configurable rules, for example:

```json
{
  "expected_version": 1,
  "actions": {
    "api_key": "block",
    "bearer_credential": "block",
    "service_token": "block",
    "private_key": "block",
    "payment_card": "mask",
    "iban": "mask",
    "email": "require_approval",
    "phone": "mask"
  }
}
```

The server publishes an immutable revision and audits the change. Identical
actions keep the current version. An outdated expected version returns
`409 DLP_POLICY_VERSION_CONFLICT`. Reload the current policy before submitting
another edit. The server derives tenant scope from its repository context.

Inbound DLP approval uses the existing pending-approval queue and
`POST /admin/decisions/{decision_id}/approve`. The operator reviews sanitized
tool arguments or safe model and memory metadata. The linked trace shows class counts. Approval
binds the agent, session, exact canonical sanitized arguments, agent policy
version, and DLP policy version. The client retries with the same request ID
for that reviewed operation, and the gateway consumes the approval once in
the transaction that claims dispatch. After a version change, obtain a fresh
decision and use a new request ID for pending work. The approval queue hides
stale decisions. Completed work under a stale version cannot be replayed for
its stored result.

## Audit and data flow

DLP runs locally on bounded content across model prompts and completions, tool
arguments and results, memory writes and reads, and analyst evidence and
summaries. The analyst still operates with read-only investigation privileges.
A request pending approval does not dispatch. Withholding after a
confirmed execution controls release of the result and preserves the recorded
execution outcome.

New audit and outcome metadata can include a policy version, detected class
names, occurrence counts, and redaction or release status. Reviewable
arguments and cached results contain only sanitized projections. Raw matches
stay out of new storage, operation logs, and export responses. Display and
export paths also mask detected content in historical records. Records and
hash inputs already persisted in the journal remain immutable, including
the exact UTF-8 payload covered by canonical version `1`. Historical backups
and original legacy rows remain subject to the deployment's retention and
access policies.

Under **Events**, download the current journal window with **Export NDJSON**
or **Export CSV**. The equivalent API routes are `GET /admin/export.ndjson`
and `GET /admin/export.csv`. Both take `after` and `limit` to bound the journal
window and use the reader capability.

The scanner uses precompiled bounded patterns and caps the inspected input
to 262,144 aggregate Unicode characters, 16,384 visited values or keys, 32
levels of nesting, 2,048 candidates for format validation, and 4,096 detected
spans per inspection. Individual token matches are bounded. Missing or
unsupported policy state and inspection limits
fail closed at the relevant boundary. The policy columns hold versions and
a fixed action vocabulary. The existing registry still covers stored review,
outcome, event, and memory fields, including their sanitized content.

## Upgrade and restore

Migration `0006` creates the versioned policy table and seeds version `1`.
It adds the DLP version binding to decisions. It preserves existing audit
rows and their head digest. Drain writers, take a verified backup before
upgrading, and retain the output from the verifier.

```sh
python scripts/backup_sqlite.py --db data/soc.sqlite3 \
  --output /restricted/backups/soc-before-0006.sqlite3 --require-journal
python scripts/verify_audit.py --db /restricted/backups/soc-before-0006.sqlite3
```

Run the upgraded service against an isolated restore before resuming live
traffic. Compare the pre-upgrade audit head and event count before accepting
new writes. Verify a new WAL snapshot after exercising DLP and test its
restore with the upgraded binary. To roll back the application, restore the
verified pre-upgrade snapshot to a clean directory and use the matching
older binary. Preserve the upgraded database when reconciling later events.
See the [audit recovery procedure](audit-integrity.md#upgrade-backup-and-rollback).

## Limits

- DLP finds recognizable textual formats. Semantic PII such as names,
  addresses, or confidential context needs separate controls.
- Obfuscated and split values, data sent across different turns or requests,
  and content encoded in files or media can escape these checks.
- Email, phone, and financial identifiers vary by locale. Internationalized
  and regional formats can be missed, and valid-looking synthetic identifiers
  can match. Use representative benign requests when tuning rules.
- Output withholding acts after provider or tool execution. It does not
  reverse side effects. Coverage is limited to content traversing the
  protected adapters.
