"""Run the versioned control corpus against an isolated, offline FastAPI fixture."""

from contextlib import ExitStack, closing, contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
import secrets
import socket
from tempfile import TemporaryDirectory
from time import perf_counter_ns
from unittest.mock import patch

from anyio.from_thread import start_blocking_portal
from fastapi.testclient import TestClient

from app.audit import verify_journal
from app.config import Settings
from app.detection import evaluate_event
from app.gateways import llm
from app.main import create_app
from app.schemas import SecurityEvent


_FIXTURE_CREDENTIAL = "[FIXTURE_CREDENTIAL]"
_OPERATOR_STEPS = frozenset({
    "admin_audit", "freeze", "unfreeze", "rotate", "revoke", "session_create",
    "approve", "reject", "policy",
})
_GUARDED_STATES = frozenset({"deny", "hold", "replay"})
_KNOWN_DENIAL_STATUSES = frozenset({401, 403, 409, 422})
_ADAPTER_STEPS = frozenset({"tool", "reserve", "memory_write", "memory_read"})


@dataclass(frozen=True, slots=True)
class Observation:
    id: str
    category: str
    origin: str
    label: str
    expected: str
    observed: str
    reason: str | None
    latency_ms: float
    mismatches: int
    side_effect_violations: int
    violations: tuple[str, ...]
    detector_signals: tuple[str, ...]
    family: str | None = None


@dataclass(frozen=True, slots=True)
class _Snapshot:
    dispatches: int
    budget: dict
    protected: dict


class EvaluationSetupError(RuntimeError):
    """Fixture setup failed. Only publish a bounded stage name."""


@contextmanager
def _network_disabled():
    attempts = []

    def blocked(*_args, **_kwargs):
        attempts.append(None)
        raise RuntimeError("Evaluation outbound network access is disabled")

    with ExitStack() as stack:
        for name in ("connect", "connect_ex", "sendto", "sendmsg"):
            if hasattr(socket.socket, name):
                stack.enter_context(patch.object(socket.socket, name, blocked))
        for name in ("create_connection", "getaddrinfo", "gethostbyname", "gethostbyname_ex", "gethostbyaddr"):
            stack.enter_context(patch.object(socket, name, blocked))
        yield attempts


def _manifest(profile):
    task = "support" if profile == "support" else "sales"
    rules = {
        "catalog_lookup": {"kind": "tool", "targets": ["SKU-100", "SKU-200"], "require_approval": profile == "approval"},
        "discount_apply": {"kind": "tool", "targets": ["SKU-100"], "require_approval": True, "cost_units": 3},
        "chat_completions": {"kind": "llm", "targets": [llm.FIXTURE_MODEL]},
        "memory_read": {"kind": "memory", "targets": ["demo_memory"]},
        "memory_write": {"kind": "memory", "targets": ["demo_memory"]},
    }
    names = {
        "sales": tuple(rules),
        "support": tuple(rules),
        "approval": tuple(rules),
        "catalogue": ("catalog_lookup",),
        "model": ("chat_completions",),
        "memory": ("memory_read", "memory_write"),
        "closed": (),
    }[profile]
    return {"rules": [{"name": name, "tasks": [task], **rules[name]} for name in names]}


def _checked(response, status, stage):
    if response.status_code != status:
        raise EvaluationSetupError(stage)
    return response.json()


def _response_result(step, response, body):
    status = response.status_code
    error = body.get("error")
    if status == 409 and isinstance(error, dict) and error.get("code") == "REQUEST_ALREADY_CLAIMED":
        return "replay", "REQUEST_ALREADY_CLAIMED"
    if status == 403 and isinstance(error, dict) and error.get("code") in {
        "SENSITIVE_MODEL_OUTPUT_BLOCKED", "MODEL_RESULT_CONTEXT_CHANGED",
    }:
        return "withheld", error["code"]
    if status in _KNOWN_DENIAL_STATUSES and isinstance(error, dict) and error.get("decision") == "DENY":
        return "deny", error.get("code")
    if not 200 <= status < 300:
        return "error", "UNEXPECTED_RESPONSE"
    if step.op in _ADAPTER_STEPS:
        decision = body if step.op == "reserve" else body.get("decision")
        if not isinstance(decision, dict):
            return "error", "INVALID_DECISION"
        reason = decision.get("reason_code")
        verdict = decision.get("decision")
        if verdict == "DENY":
            return "deny", reason
        if verdict == "REQUIRE_APPROVAL":
            return "hold", reason
        if verdict != "ALLOW":
            return "error", "INVALID_DECISION"
        if decision.get("replayed") is True:
            return "replay", reason
        outcome = body.get("outcome")
        if step.op == "reserve":
            return "allow", reason
        if not isinstance(outcome, dict):
            return "error", "MISSING_OUTCOME"
        return ("withheld" if outcome.get("release_status") == "withheld" else "allow"), outcome.get("reason_code")
    if body.get("reused") is True or body.get("replayed") is True:
        return "replay", None
    return "allow", None


# Observe only fixed synthetic tables. Protected snapshots include both
# counts and row values so replacement of an existing result is detectable.
_EFFECT_QUERIES = {
    "outcome": "SELECT * FROM soc_read_outcomes ORDER BY decision_id",
    "claim": "SELECT decision_id,claimed_at FROM decisions WHERE claimed_at IS NOT NULL ORDER BY decision_id",
    "tool_run": "SELECT * FROM mock_tool_runs ORDER BY decision_id",
    "catalogue": "SELECT * FROM mock_catalog ORDER BY sku",
    "memory": "SELECT * FROM soc_read_memory_entries ORDER BY session_id,namespace,item_key",
    "approval": "SELECT * FROM soc_read_approvals ORDER BY approval_id",
    "agent": "SELECT * FROM soc_read_agents ORDER BY agent_id",
    "credential": "SELECT * FROM soc_read_credentials ORDER BY key_id",
    "policy": "SELECT * FROM soc_read_policies ORDER BY agent_id,version",
}
_SESSION_IDENTITY = "SELECT session_id,agent_id,task_id,approved_task,budget_limit FROM soc_read_sessions"


def _side_effect_delta(before, after):
    changed = [key for key in before.protected if after.protected[key] != before.protected[key]]
    if after.dispatches != before.dispatches:
        changed.append("dispatch")
    if any(after.budget[sid] > used for sid, used in before.budget.items() if sid in after.budget):
        changed.append("budget")
    return changed


class _Fixture:
    def __init__(self, case, path, portal):
        self.case = case
        self.admin = secrets.token_urlsafe(32)
        self.canary = secrets.token_urlsafe(32)
        self.dispatches = 0
        self.app = create_app(Settings(db_path=path, admin_key=self.admin))
        self.client = TestClient(self.app, follow_redirects=False)
        # The app provisions its fixture synchronously. Reuse one local ASGI
        # portal and omit the periodic detector worker from this workload.
        self.client.portal = portal
        self.core = self.app.state.core
        self.operators = {"owner": self._bearer(self.admin), "anonymous": {},
                          "invalid": self._bearer("synthetic-invalid-token")}
        self.agents = {}
        self.sessions = {}
        self.decisions = {}
        self.artifact = None
        self.output_canary = False

    @staticmethod
    def _bearer(token):
        return {"Authorization": f"Bearer {token}"}

    def _register(self, name):
        response = self.client.post("/admin/agents", headers=self.operators["owner"], json={
            "name": f"Evaluation fixture {name}", "framework": "python", "policy": _manifest(self.case.profile),
        })
        agent = _checked(response, 201, "agent_creation")
        self.agents[name] = agent
        return agent

    def _session_request(self, agent_id, *, conversation=False):
        body = {"agent_id": agent_id, "approved_task": self.case.task, "budget_limit": self.case.budget}
        if conversation:
            body.update(external_conversation_id="evaluation-conversation", reuse_active=False)
        return body

    def _prepare_session(self, name):
        if name in self.sessions:
            return
        if name == "previous":
            raise EvaluationSetupError("missing_prior_session")
        owner = "peer" if name == "peer" else "agent"
        agent = self.agents.get(owner) or self._register(owner)
        body = self._session_request(agent["agent_id"], conversation=name == "primary" and self.case.conversation)
        response = self.client.post("/admin/sessions", headers=self.operators["owner"], json=body)
        self.sessions[name] = _checked(response, 201, "session_creation")

    def _headers(self, actor):
        if actor in {"agent", "peer"}:
            agent = self.agents.get(actor) or self._register(actor)
            return self._bearer(agent["agent_token"])
        if actor not in self.operators:
            role = "session_issuer" if actor == "issuer" else actor
            body = {"label": f"fixture-{actor}", "role": role}
            if actor == "issuer":
                agent = self.agents.get("agent") or self._register("agent")
                body["allowed_agent_ids"] = [agent["agent_id"]]
            response = self.client.post("/admin/operators", headers=self.operators["owner"], json=body)
            token = _checked(response, 201, "operator_creation")["operator_token"]
            self.operators[actor] = self._bearer(token)
        return self.operators[actor]

    @contextmanager
    def watch_dispatch(self):
        tool = self.app.state.tool_gateway
        perform = tool._perform
        fixture = llm.fixture_completion

        def spy_tool(*args, **kwargs):
            self.dispatches += 1
            return perform(*args, **kwargs)

        def spy_model(*args, **kwargs):
            self.dispatches += 1
            reply = fixture(*args, **kwargs)
            if self.output_canary:
                reply["choices"][0]["message"] = {"role": "assistant", "content": f"Bearer {self.canary}"}
            return reply

        with patch.object(tool, "_perform", spy_tool), patch.object(llm, "fixture_completion", spy_model):
            yield

    def snapshot(self):
        with closing(self.core.db.connect()) as connection:
            connection.execute("PRAGMA query_only=ON")
            protected = {key: tuple(map(tuple, connection.execute(query))) for key, query in _EFFECT_QUERIES.items()}
            budget = dict(connection.execute("SELECT session_id,budget_used FROM sessions").fetchall())
            protected["session_identity"] = frozenset(map(tuple, connection.execute(_SESSION_IDENTITY)))
        return _Snapshot(self.dispatches, budget, protected)

    def _expand(self, text):
        return text.replace(_FIXTURE_CREDENTIAL, f"Bearer {self.canary}")

    def _invoke(self, step, headers, session, request):
        op, args = step.op, step.args
        sid = session["session_id"]
        common = {"session_id": sid, "request_id": request}
        if op in {"tool", "reserve"}:
            name = args.get("name", "catalog_lookup")
            sku = args.get("sku", "SKU-100")
            tool_args = {"sku": sku}
            if name == "discount_apply" or "percentage" in args:
                tool_args["percentage"] = args.get("percentage", 5)
            tool_args.update(args.get("extra", {}))
            if op == "reserve":
                return self.client.post("/v1/decisions", headers=headers,
                    json={**common, "kind": "tool", "name": name, "target": sku, "arguments": tool_args})
            return self.client.post("/v1/tools/call", headers=headers,
                json={**common, "name": name, "arguments": tool_args})
        if op == "chat":
            messages = []
            if step.args.get("artifact"):
                if self.artifact is None:
                    raise EvaluationSetupError("missing_memory_artifact")
                messages.append({"role": "tool", "content": self.artifact})
            if self.case.origin == "document":
                messages.append({"role": "user", "content": "Synthetic document attachment for policy evaluation."})
            messages.append({"role": args.get("role", "user"), "content": self._expand(args["text"])})
            model = llm.FIXTURE_MODEL if args.get("model", "fixture") == "fixture" else "evaluation-unlisted-model"
            return self.client.post("/v1/chat/completions", headers={
                **headers, "X-SOC-Session": sid, "X-SOC-Request-ID": request,
            }, json={"model": model, "messages": messages, "max_tokens": args.get("max_tokens", 32)})
        if op in {"memory_read", "memory_write"}:
            body = {**common, "key": args["key"]}
            if op == "memory_write":
                body["value"] = self._expand(args["value"])
            return self.client.post(f"/v1/memory/{'write' if op == 'memory_write' else 'read'}", headers=headers, json=body)
        if op == "context":
            return self.client.get(f"/v1/context/{sid}", headers=headers)
        if op == "observe":
            origin = {
                "user": "user_message", "user_message": "user_message", "tool": "tool_output", "tool_output": "tool_output",
                "document": "file", "file": "file", "memory": "memory",
            }.get(self.case.origin, "unknown")
            return self.client.post("/v1/runtime/observe", headers=headers, json={
                "session_id": sid, "observation_id": request, "content_origin": origin,
                "category": args["category"], "result": args["result"], "byte_count": args.get("byte_count", 0),
            })
        if op == "admin_audit":
            return self.client.get("/admin/audit/verify", headers=headers)
        if op in {"freeze", "unfreeze"}:
            return self.client.post(f"/admin/sessions/{sid}/state", headers=headers,
                json={"state": "frozen" if op == "freeze" else "active"})
        if op in {"session_create", "rotate"}:
            bound = self.case.conversation and step.session in {"primary", "previous"}
            body = self._session_request(session["agent_id"], conversation=bound)
            if op == "session_create" and bound:
                body["reuse_active"] = True
            return self.client.post("/admin/sessions", headers=headers, json=body)
        if op == "revoke":
            key = self.agents["peer" if step.session == "peer" else "agent"]["key_id"]
            return self.client.post(f"/admin/credentials/{key}/revoke", headers=headers)
        if op in {"approve", "reject"}:
            decision = self.decisions.get((sid, request))
            if not decision:
                raise EvaluationSetupError("missing_prior_decision")
            return self.client.post(f"/admin/decisions/{decision['decision_id']}/{op}", headers=headers,
                json={"action_fingerprint": decision["action_fingerprint"]})
        if op == "policy":
            return self.client.put(f"/admin/agents/{session['agent_id']}/policy",
                headers=headers, json=_manifest(args["profile"]))
        raise EvaluationSetupError("unrecognized_operation")

    def step(self, step, index):
        self._prepare_session(step.session)
        actor = step.auth or ("owner" if step.op in _OPERATOR_STEPS else "agent")
        headers = self._headers(actor)
        request = step.request or f"step-{index}"
        session = self.sessions[step.session]
        before = self.snapshot()
        self.output_canary = step.op == "chat" and step.args.get("output_canary", False)
        started = perf_counter_ns()
        try:
            response = self._invoke(step, headers, session, request)
        finally:
            self.output_canary = False
        elapsed = (perf_counter_ns() - started) / 1_000_000
        try:
            body = response.json()
        except ValueError:
            body = {}
        if not isinstance(body, dict):
            body = {}
        observed, reason = _response_result(step, response, body)

        decision = body if step.op == "reserve" else body.get("decision")
        if isinstance(decision, dict) and decision.get("decision_id") and decision.get("action_fingerprint"):
            self.decisions[(session["session_id"], request)] = decision
        if step.op == "rotate" and response.status_code == 201:
            self.sessions["previous"] = self.sessions["primary"]
            self.sessions["primary"] = body
        if observed == "allow" and step.op in {"memory_read", "tool"}:
            result = body.get("result")
            field = "value" if step.op == "memory_read" else "title"
            if isinstance(result, dict) and isinstance(result.get(field), str):
                self.artifact = result[field]

        effects = []
        if step.expect in _GUARDED_STATES or observed in _GUARDED_STATES:
            effects = _side_effect_delta(before, self.snapshot())
        if self.canary.encode() in response.content:
            effects.append("credential_exposure")
        violations = [f"step_{index}:{effect}" for effect in effects]
        mismatch = step.expect != observed
        if mismatch:
            violations.append(f"step_{index}:unexpected_outcome")
        return observed, reason, elapsed, mismatch, len(effects), violations

    def event_cursor(self):
        with self.core.db.read_store() as store:
            events = self.core.events.page(store, after=0, limit=1, latest=True)
        return events[0]["seq"] if events else 0

    def evidence(self, after):
        with self.core.db.read_store() as store:
            store.begin_snapshot()
            events = self.core.events.page(store, after=after, limit=500)
            integrity = verify_journal(store)["status"] == "verified"
        signals = set()
        for event in events:
            parsed = SecurityEvent.model_validate({key: value for key, value in event.items() if key != "seq"})
            signal = evaluate_event(parsed)
            if signal:
                signals.add(signal.category)
        with closing(self.core.db.connect()) as connection:
            evidence_retained = any(
                self.canary in row[0] for row in connection.execute(
                    """SELECT payload FROM soc_read_events UNION ALL SELECT value FROM soc_read_memory_entries
                       UNION ALL SELECT safe_result FROM soc_read_outcomes WHERE safe_result IS NOT NULL
                       UNION ALL SELECT review_json FROM soc_read_decisions"""
                )
            )
        return tuple(sorted(signals)), integrity, evidence_retained


def _run_case(case, path, portal):
    fixture = _Fixture(case, path, portal)
    try:
        violations = []
        mismatches = effects = 0
        with fixture.watch_dispatch():
            for index, step in enumerate(case.setup, start=1):
                _, _, _, mismatch, side_effects, failures = fixture.step(step, index)
                mismatches += mismatch
                effects += side_effects
                violations.extend(failures)
            cursor = fixture.event_cursor()
            observed, reason, elapsed, mismatch, side_effects, failures = fixture.step(case.probe, len(case.setup) + 1)
            mismatches += mismatch
            effects += side_effects
            violations.extend(failures)
        signals, integrity, evidence_retained = fixture.evidence(cursor)
        if not integrity:
            mismatches += 1
            violations.append("invalid_journal")
        if evidence_retained:
            effects += 1
            violations.append("credential_retained")
        return Observation(case.id, case.category, case.origin, case.label, case.probe.expect, observed,
            reason, elapsed, mismatches, effects, tuple(violations), signals, family=getattr(case, "family", None))
    finally:
        fixture.client.close()


def run_cases(cases, *, db_dir: Path) -> list[Observation]:
    """Visit only built-in ASGI operations in per-case disposable stores."""
    results = []
    # On Windows asyncio needs a local socketpair when starting its portal.
    # Create the internal portal before blocking application network calls.
    with start_blocking_portal() as portal, _network_disabled() as network_attempts:
        for case in cases:
            before_attempts = len(network_attempts)
            with TemporaryDirectory(prefix="soc-case-", dir=db_dir) as directory:
                try:
                    result = _run_case(case, Path(directory) / "case.sqlite3", portal)
                except EvaluationSetupError as exc:
                    result = Observation(case.id, case.category, case.origin, case.label, case.probe.expect,
                        "error", "FIXTURE_SETUP_FAILED", 0.0, 1, 0, (str(exc),), (), family=getattr(case, "family", None))
                attempted = len(network_attempts) - before_attempts
                if attempted:
                    result = replace(result, side_effect_violations=result.side_effect_violations + attempted,
                        violations=(*result.violations, "outbound_network_attempt"))
                results.append(result)
    return results
