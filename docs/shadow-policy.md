# Candidate policy shadowing

## Operator workflow

1. In **Policy Governance**, select an agent and create a policy draft against
   its effective version. Confirm the candidate digest and rule diff.
2. As an owner, select that draft for shadowing. Each agent can have one
   selected candidate. Requests continue to use the effective policy for
   authorization, claims, charges, approvals, and containment.
3. Open **Shadow Report** and group by policy, tool, or agent. Compare the
   recorded effective decision with the candidate result before deciding
   whether to promote. Export the same report window as CSV or JSON.
4. Pause the selection when enough traffic has been observed. A different
   authorized credential reviews the exact candidate. An owner activates
   the reviewed draft with a short operational reason, such as
   `Observed catalogue access with the expected review rules`. The
   `policy.activated` journal entry records the reason alongside the
   actor, review, and candidate metadata.

The promotion requirement tracks the exact manifest digest for that agent.
It applies after pausing and to a new draft with the same digest. The
owner-direct policy update returns `409 SHADOW_REVIEW_REQUIRED` for a digest
with shadow history. Use the reviewed activation route for those policies.
A draft with a different digest starts its own history.

## API reference

Use named operator bearer credentials for these endpoints. The local FastAPI
reference is available at `/docs` and `/openapi.json`.

| Method and path | Access | Contract |
| --- | --- | --- |
| `GET /admin/agents/{agent_id}/policies` | Read | Includes a nullable `shadow_candidate` with `change_id`, `candidate_digest`, `effective_version`, `candidate_version`, and `selected_at`. Change records include `shadowed`. |
| `PUT /admin/agents/{agent_id}/shadow` | Owner | Pass the draft's `change_id` and `candidate_digest`. The server checks the draft's agent, state, digest, and effective base before selecting it. |
| `DELETE /admin/agents/{agent_id}/shadow/{change_id}` | Owner | Pauses the specified selection and returns HTTP 204. The historical evidence stays available. |
| `POST /admin/policy-changes/{change_id}/review` | Policy reviewer | Pass the exact `candidate_digest` and review `verdict`. The reviewer uses a different credential from the draft author. |
| `POST /admin/policy-changes/{change_id}/activate` | Owner | Pass `candidate_digest` and, for a shadowed digest, a printable `reason` of up to 240 characters. The server trims the reason and requires text. A missing required reason returns `422 SHADOW_PROMOTION_REASON_REQUIRED`. |
| `GET /admin/shadow/report` | Read | `group_by` accepts `policy` (default), `tool`, or `agent`. `format` accepts `json` (default) or `csv`. Optional filters are `agent_id` and an exclusive `before` event sequence. `limit` defaults to 1,000 and accepts up to 5,000. |

For a JSON report grouped by tool and a CSV grouped by policy:

```sh
curl --fail --silent --show-error \
  --header "Authorization: Bearer $SOC_OPERATOR_TOKEN" \
  "http://127.0.0.1:8765/admin/shadow/report?group_by=tool"
curl --fail --silent --show-error \
  --header "Authorization: Bearer $SOC_OPERATOR_TOKEN" \
  --output shadow-report.csv \
  "http://127.0.0.1:8765/admin/shadow/report?group_by=policy&format=csv"
```

The JSON response gives the scanned window and indicates whether an
earlier page is available. Use `next_before` as the next `before` cursor
with the same filters. JSON and CSV group the same evaluations for a given
window. The effective version is the numeric policy version used by live
enforcement. The candidate version is the immutable change ID of the draft
observed at the time of the event. The difference count compares evaluated
verdicts, with unavailable evaluations counted separately.

## Evidence and limits

`policy.shadow_evaluated` connects the first eligible durable decision with
the candidate result. The record includes `effective_version`,
`candidate_version`, and `would_be_decision`. The candidate evaluates deterministic policy matching
and approval requirements for the same normalized action and trusted session.
It can report `would_allow`, `would_deny`, or `would_require_approval`.
A candidate integrity failure is `unavailable`. The event and report omit
action arguments and targets. Enter promotion reasons without secrets or
customer data because the journal retains that text.

Only eligible requests evaluated while the candidate is selected form the
sample. Authentication failures, frozen or stale sessions, content-guard
blocks, requests that fail action normalization, and repeated requests fall
outside that sample. The candidate result models rule matching. It provides
no estimate of counterfactual credit consumption, approval fulfillment,
executions, or model and tool outcomes. Check `window.scanned` and `window.skipped` to see how much evidence contributed.
Use the underlying journal when investigating an enforced decision or execution.

The service uses the server's single local tenant. Report access requires the
operator `read` capability, which is granted to owners, analysts, responders,
and viewers.

## Upgrade and recovery

Follow the [SQLite migration and recovery guide](storage-migrations.md) to
take and verify a pre-upgrade WAL snapshot. Startup applies additive schema
migration `0003` (`policy_shadowing`). It creates tenant-scoped selection
history with pinned candidate digests, an index that enforces one active candidate per agent, and a
reporting index over shadow events. Existing events and their audit digests
are preserved. Verify readiness and the journal identity before resuming
writers.

Pausing a candidate is an operator action. If you must restore a prior
application version, start that version with a verified pre-upgrade snapshot
restored into a fresh directory. Preserve the newer database for
reconciliation of activity after the snapshot.
