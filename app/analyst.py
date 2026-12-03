"""Read-only evidence summaries. The offline mode is visibly deterministic."""
import json
from collections import Counter
import httpx
from .core import SocError
from .credential_broker import BrokerUnavailable
from .dlp import action_for
from .dlp_policy import current_policy
from .gateways.llm import UpstreamRequest, bounded_upstream
from .ops_log import operational_error
from .security import canonical_json
from .guardrails import inspect_dlp
from .identity import require_capability


_WITHHOLD = {"block", "require_approval"}


def offline_summary(incident, *, source="offline_deterministic"):
    evidence = incident["evidence"]
    distinct = list(dict.fromkeys(item["explanation"] for item in evidence))
    return {"source":source,
            "summary":" ".join(distinct) if distinct else "There is no recorded evidence for this incident.",
            "uncertainty":"The recorded signals support a review; they do not establish malicious intent or an external compromise. Unobserved operations remain outside this evidence set.",
            "citations":[item["event"]["event_id"] for item in evidence]}


def _withheld_summary(source="offline_fallback"):
    return {"source":source, "summary":"The data policy withheld sensitive evidence from this summary.",
            "uncertainty":"No conclusion was released.", "citations":[]}


def _local_release(core, incident, policy, *, source, extra_secrets=()):
    review = inspect_dlp(core, offline_summary(incident, source=source), extra_secrets=extra_secrets)
    action = action_for(review, policy.actions)
    return (_withheld_summary(source) if action in _WITHHOLD else review.value), review.counts, action


def summarize(core, detector, incident_id, operator, external=False):
    with core.db.read_store() as c:
        require_capability(c, operator, "analyze")
    incident = detector.detail(incident_id, refresh=False, redact=False)
    if external and not core.settings.enable_external_analyst:
        raise SocError("EXTERNAL_ANALYST_DISABLED", 403)
    # Persist intent before any optional external inference. No prompts or keys
    # are journaled; the analyst has no execution tools or response capability.
    scope = "llm.analyst"
    reference = None
    with core.db.write_store() as c:
        require_capability(c, operator, "analyze")
        policy = current_policy(c)
        if external:
            reference = core.credential_reference(c, scope)
        core.events.append(c, event_type="analyst.summary_started", source="analyst", actor_type="operator",
            actor_id=operator.operator_id, agent_id=incident["agent_id"], session_id=incident["session_id"], task_id=incident["task_id"],
            details={"incident_id":incident_id,"external":external})
    result, output_counts, output_action = _local_release(core, incident, policy, source="offline_deterministic")
    observed = Counter(output_counts)
    input_action = "clear"
    if external:
        evidence = [{"event_id":item["event"]["event_id"], "event_type":item["event"]["event_type"],
                     "reason_code":item["event"].get("reason_code"), "explanation":item["explanation"],
                     "confidence":item["confidence"]} for item in incident["evidence"][:30]]
        extra = ()
        try:
            settings = core.settings
            credential = core.broker.resolve(reference, scope=scope, audience=settings.upstream_url)
            extra = (credential.secret,)
            inspected = inspect_dlp(core, evidence, extra_secrets=extra)
            observed.update(inspected.counts)
            input_action = action_for(inspected, policy.actions)
            if input_action in _WITHHOLD:
                raise ValueError("Protected analyst input")
            with core.db.read_store() as c:
                c.begin_snapshot()
                require_capability(c, operator, "analyze")
                if current_policy(c).version != policy.version:
                    raise ValueError("Analyst policy changed")
            safe_evidence = inspected.value
            body = {"model":settings.upstream_model, "stream":False, "max_tokens":384,
                    "messages":[{"role":"system","content":"Summarize only the supplied security evidence. Explain uncertainty. Return JSON with summary (string), uncertainty (string), and citations (array of supplied event IDs). Do not request tools or infer missing evidence."},
                                {"role":"user", "content":canonical_json(safe_evidence)}]}
            request = UpstreamRequest(settings.upstream_url, settings.request_timeout, scope, credential)
            reply = bounded_upstream(request, body)
            reply_review = inspect_dlp(core, reply, extra_secrets=extra)
            output_action = action_for(reply_review, policy.actions)
            observed.update(reply_review.counts)
            if output_action in _WITHHOLD:
                raise ValueError("Protected analyst output")
            raw = reply["choices"][0]["message"]["content"]
            if not isinstance(raw, str) or len(raw) > 5000:
                raise ValueError("Invalid analyst response")
            # Recheck decoded fields to catch values represented by JSON escapes.
            decoded = inspect_dlp(core, json.loads(raw), extra_secrets=extra)
            decoded_action = action_for(decoded, policy.actions)
            observed.update({key: max(0, count - reply_review.counts.get(key, 0)) for key, count in decoded.counts.items()})
            if decoded_action in _WITHHOLD:
                output_action = decoded_action
                raise ValueError("Protected analyst output")
            if decoded_action == "mask":
                output_action = "mask"
            parsed = decoded.value
            ids = {item["event_id"] for item in safe_evidence}
            citations = parsed.get("citations")
            if (not isinstance(parsed.get("summary"), str) or not isinstance(parsed.get("uncertainty"), str)
                    or not isinstance(citations, list) or not citations or any(not isinstance(x,str) or x not in ids for x in citations)
                    or len(parsed["summary"])>3000 or len(parsed["uncertainty"])>1500):
                raise ValueError("Invalid evidence citations")
            result = {"source":"external_model", "summary":parsed["summary"], "uncertainty":parsed["uncertainty"], "citations":citations}
        except (BrokerUnavailable, httpx.HTTPError, ValueError, KeyError, IndexError, TypeError, AttributeError):
            operational_error("ANALYST_RESPONSE_UNAVAILABLE")
            result, output_counts, fallback_action = _local_release(core, incident, policy, source="offline_fallback", extra_secrets=extra)
            if output_action == "clear":
                output_action = fallback_action
            observed.update({key: max(0, count - observed[key]) for key, count in output_counts.items()})
    with core.db.write_store() as c:
        require_capability(c, operator, "analyze")
        if current_policy(c).version != policy.version:
            result = _withheld_summary()
            output_action = "policy_changed"
        core.events.append(c, event_type="analyst.summary_requested", source="analyst", actor_type="operator",
            actor_id=operator.operator_id, agent_id=incident["agent_id"], session_id=incident["session_id"], task_id=incident["task_id"],
            details={"incident_id":incident_id, "summary_source":result["source"], "evidence_count":len(result["citations"]),
                     "dlp_policy_version":policy.version, "dlp_counts":dict(+observed),
                     "dlp_input_action":input_action, "dlp_output_action":output_action})
    return result
