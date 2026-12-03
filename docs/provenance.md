# Session provenance and taint

In **Agents**, session rows show active taint. **Approvals** and **Decisions**
show the taint used for the request. The linked journal records show the
server source, labels, and whether the data entered the session. The record
stores metadata without copying the prompt, document, or result.

| Server-observed source | How it affects the session |
| --- | --- |
| Model prompts | Caller-supplied messages add `untrusted_external`, regardless of the message role. DLP findings also add `sensitive`. |
| SDK content ingestion | Actual submitted text adds `untrusted_external`. DLP findings also add `sensitive`. A reported web, email, file, user, tool, or memory origin is an advisory hint. |
| External catalogue and model results | Released data adds `untrusted_external`. DLP matches evaluated before redaction also add `sensitive` when the safe result is released. Withheld results retain their labels in evidence. |
| Local catalogue results and the deterministic model fixture | Service-generated content starts with a trusted source. Model responses inherit the session's taint. DLP findings still apply. |
| Protected memory | Caller-written content is untrusted. A released read from lease-private memory adds `sensitive` and `untrusted_external`. Current reads link to the server's write provenance when available. |

`trusted` describes an individual result the service derives from a trusted
source. It cannot remove a session flag. The core never takes a trust label
from the caller. `POST /v1/runtime/observe` records advisory metadata only.

Bound conversations share taint across leases for the same tenant and agent.
Unbound sessions have their own scope. New leases, unfreezing a session, and
restarting the service preserve the flags. Memory values remain lease-local.

## Policy and API

Add optional conditions to a rule in the existing governance workflow. The
rule still has to match a supported action, an allowed target and the approved
task. Conditions can only deny or require approval. A condition matches when
every flag in `when_all` is present. Denial takes precedence over approval.

```json
{
  "kind": "llm",
  "name": "chat_completions",
  "targets": ["your-configured-model"],
  "tasks": ["sales"],
  "cost_units": 1,
  "taint_conditions": [{"when_all": ["untrusted_external"], "effect": "require_approval"}],
  "lethal_trifecta": "deny"
}
```

On an attempted external model or brokered catalogue dispatch, both taint
flags activate the lethal trifecta guard. The default is `deny`. A rule may
specify `require_approval`. Other local operations can have their own
conditions. An approved review binds the exact action, DLP policy, effective
policy version, and current taint. For an unconditional local rule, a new
`untrusted_external` flag alone leaves its existing review valid. On outbound
and taint-conditioned rules both flags matter. If relevant flags change, retrying an unclaimed
decision returns `TAINT_CONTEXT_CHANGED`, refunds any unused reservation,
and requires a new request ID. Outbound adapters recheck a claim before
dispatch and again before release. Shadow candidates evaluate the same
recorded taint and have evidence-only results.

`GET /v1/context/{session_id}` returns active `taint` to the authorized agent.
`POST /v1/runtime/ingest` accepts `session_id`, `content` (1 to 32,000
characters), and an optional `content_origin`. It inspects the supplied text
and returns `provenance_id`, `source`, `labels`, and `taint`. It does not cache
the text or send it to a model or tool. The SDK exposes the same operation.

```python
with RuntimeClient(base_url=soc_url, agent_token=agent_token, session_id=session_id) as runtime:
    receipt = runtime.ingest(document_text, content_origin="file")
```

## Migration and recovery

Migration `0007` adds indexed tenant-scoped state, audit-linked provenance,
and a decision taint snapshot. It seeds context flags from retained server
events about model calls, memory access, and DLP findings where available.
It does not infer flags from historical SDK reports or rewrite audit payloads.
Record IDs, labels, and scope state commit alongside their canonical v1 audit
event. The conversation scope key is in the sensitive column registry.

Quiesce writers and verify a WAL snapshot before upgrading. After verifying
the upgrade, create and inspect a separate snapshot from the upgraded writer.

```sh
python scripts/backup_sqlite.py --db data/soc.sqlite3 --output /restricted/backups/soc-before-0007.sqlite3 --require-journal
python scripts/verify_audit.py --db /restricted/backups/soc-before-0007.sqlite3
```

Restore an upgraded snapshot into a clean private directory. Check its audit
head and confirm a bound conversation retains its labels. For rollback,
restore the verified pre-upgrade snapshot to a separate directory and use the
matching older writer. Keep the upgraded snapshot for reconciliation. See the
[audit restore procedure](audit-integrity.md#upgrade-backup-and-rollback).

## Limits

- The SOC observes data crossing its protected gateways and SDK ingestion.
  Direct network calls, local files read outside an adapter, and data hidden
  from the service are outside its visibility.
- Session taint is a conservative approximation of the agent's context
  window. It persists when messages are dropped. It does not track individual
  tokens or internal model state.
- DLP detects recognizable patterns. Metadata, pre-upgrade history, and
  indirect or encoded references can leave incomplete provenance.
- A taint change can prevent a later claim, dispatch check, or result release.
  It cannot reverse a request already sent to an external service.
