"""Read-only evidence summaries. The offline mode is visibly deterministic."""
import json
import httpx
from .core import SocError
from .credential_broker import BrokerUnavailable
from .gateways.llm import UpstreamRequest, bounded_upstream
from .ops_log import operational_error
from .security import canonical_json
from .guardrails import inspect_for_core
from .identity import require_capability


def offline_summary(incident, *, source="offline_deterministic"):
    evidence = incident["evidence"]
    distinct = list(dict.fromkeys(item["explanation"] for item in evidence))
    return {"source":source,
            "summary":" ".join(distinct) if distinct else "There is no recorded evidence for this incident.",
            "uncertainty":"The recorded signals support a review; they do not establish malicious intent or an external compromise. Unobserved operations remain outside this evidence set.",
            "citations":[item["event"]["event_id"] for item in evidence]}


def summarize(core, detector, incident_id, operator, external=False):
    with core.db.read_store() as c:
        require_capability(c, operator, "analyze")
    incident = detector.detail(incident_id)
    if external and not core.settings.enable_external_analyst:
        raise SocError("EXTERNAL_ANALYST_DISABLED", 403)
    # Persist intent before any optional external inference. No prompts or keys
    # are journaled; the analyst has no execution tools or response capability.
    scope = "llm.analyst"
    reference = None
    with core.db.write_store() as c:
        require_capability(c, operator, "analyze")
        if external:
            reference = core.credential_reference(c, scope)
        core.events.append(c, event_type="analyst.summary_started", source="analyst", actor_type="operator",
            actor_id=operator.operator_id, agent_id=incident["agent_id"], session_id=incident["session_id"], task_id=incident["task_id"],
            details={"incident_id":incident_id,"external":external})
    result = offline_summary(incident)
    if external:
        safe_evidence = [{"event_id":item["event"]["event_id"], "event_type":item["event"]["event_type"],
                          "reason_code":item["event"]["reason_code"], "explanation":item["explanation"],
                          "confidence":item["confidence"]} for item in incident["evidence"][:30]]
        try:
            body = {"model":core.settings.upstream_model, "stream":False, "max_tokens":384,
                    "messages":[{"role":"system","content":"Summarize only the supplied security evidence. Explain uncertainty. Return JSON with summary (string), uncertainty (string), and citations (array of supplied event IDs). Do not request tools or infer missing evidence."},
                                {"role":"user", "content":canonical_json(safe_evidence)}]}
            settings = core.settings
            credential = core.broker.resolve(reference, scope=scope, audience=settings.upstream_url)
            if inspect_for_core(core, body, extra_secrets=(credential.secret,)):
                raise ValueError("Protected analyst input")
            request = UpstreamRequest(settings.upstream_url, settings.request_timeout, scope, credential)
            reply = bounded_upstream(request, body)
            if inspect_for_core(core, reply, extra_secrets=(credential.secret,)):
                raise ValueError("Protected analyst output")
            raw = reply["choices"][0]["message"]["content"]
            if not isinstance(raw, str) or len(raw) > 5000:
                raise ValueError("Invalid analyst response")
            parsed = json.loads(raw)
            ids = {item["event_id"] for item in safe_evidence}
            citations = parsed.get("citations")
            if (not isinstance(parsed.get("summary"), str) or not isinstance(parsed.get("uncertainty"), str)
                    or not isinstance(citations, list) or not citations or any(not isinstance(x,str) or x not in ids for x in citations)
                    or len(parsed["summary"])>3000 or len(parsed["uncertainty"])>1500 or inspect_for_core(core, parsed, extra_secrets=(credential.secret,))):
                raise ValueError("Invalid evidence citations")
            result = {"source":"external_model", "summary":parsed["summary"], "uncertainty":parsed["uncertainty"], "citations":citations}
        except (BrokerUnavailable, httpx.HTTPError, ValueError, KeyError, IndexError, TypeError, AttributeError):
            operational_error("ANALYST_RESPONSE_UNAVAILABLE")
            result = offline_summary(incident, source="offline_fallback")
    with core.db.write_store() as c:
        require_capability(c, operator, "analyze")
        core.events.append(c, event_type="analyst.summary_requested", source="analyst", actor_type="operator",
            actor_id=operator.operator_id, agent_id=incident["agent_id"], session_id=incident["session_id"], task_id=incident["task_id"],
            details={"incident_id":incident_id, "summary_source":result["source"], "evidence_count":len(result["citations"])})
    return result
