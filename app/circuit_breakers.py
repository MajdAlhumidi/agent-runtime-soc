"""Deterministic circuit thresholds over bounded, tenant-scoped counter deltas."""
from dataclasses import dataclass
from .actions import action_cost, match_policy_rule
from .schemas import CircuitBreakerRule

from .provenance import scope_key
from .security import canonical_json, fingerprint, now
from .storage.statements import Statement


WINDOW_LIMIT = 512
BASELINE_SECONDS = 3600
BUCKET_SECONDS = 60


def session_scope(session):
    return canonical_json(scope_key(session["session_id"], session["conversation_digest"]))


def containment_reason(repository, session, kind, name, captured):
    state = repository.run(Statement.BREAKER_ACTIVE, (
        session["agent_id"], captured, session_scope(session), name if kind == "tool" else None,
    )).fetchone()
    if state is None:
        return None
    if state["action"] == "throttle":
        return "CIRCUIT_BREAKER_THROTTLED"
    return "SESSION_FROZEN" if state["scope"] == "session" else "CIRCUIT_BREAKER_FROZEN"


@dataclass(frozen=True, slots=True)
class Trip:
    rule: CircuitBreakerRule
    observed: int
    samples: int
    baseline_samples: int = 0
    baseline_bad: int = 0
    overflow: bool = False

    @property
    def reason(self):
        if self.rule.action == "throttle":
            return "CIRCUIT_BREAKER_THROTTLED"
        return "SESSION_FROZEN" if self.rule.scope == "session" else "CIRCUIT_BREAKER_FROZEN"

    def evidence(self):
        return {
            "rule_id": self.rule.id, "detector": self.rule.detector, "scope": self.rule.scope,
            "action": self.rule.action, "window_seconds": self.rule.window_seconds,
            "threshold": self.rule.threshold, "observed": self.observed, "samples": self.samples,
            "baseline_samples": self.baseline_samples, "baseline_bad": self.baseline_bad,
            "window_overflow": self.overflow,
        }


class CircuitWindow:
    """Observe one normalized request across effective and candidate decisions."""

    def __init__(self, repository, session, action, safe_arguments):
        self.repository = repository
        self.session = session
        self.action = action
        self.safe_arguments = safe_arguments
        self.captured = now()
        self._windows = {}
        self._baseline = None
        self._signature = None
        self._scope_key = None

    @property
    def agent(self):
        return self.session["agent_id"]

    @property
    def scope_key(self):
        if self._scope_key is None:
            self._scope_key = session_scope(self.session)
        return self._scope_key

    @property
    def signature(self):
        if self._signature is None:
            self._signature = fingerprint([
                self.action.kind, self.action.name, self.action.target, self.safe_arguments,
            ])
        return self._signature

    def _rows(self, rule):
        key = (rule.id, rule.scope, rule.window_seconds)
        if key not in self._windows:
            previous = self.repository.run(Statement.BREAKER_LATEST_TRIP, (
                self.agent, rule.scope, rule.id, self.scope_key, self.action.name,
            )).fetchone()[0]
            since = self.captured - rule.window_seconds
            if previous is not None:
                since = max(since, previous)
            args = (self.agent, since, self.captured, self.signature)
            if rule.scope == "agent":
                statement = Statement.BREAKER_AGENT_WINDOW
            elif rule.scope == "session":
                statement = Statement.BREAKER_SESSION_WINDOW
                args += (self.scope_key,)
            else:
                statement = Statement.BREAKER_TOOL_WINDOW
                args += (self.scope_key, self.action.name)
            self._windows[key] = self.repository.run(statement, args).fetchall()
        return self._windows[key]

    def _drift(self, rule, rows, projected_denial, include):
        if self._baseline is None:
            self._baseline = self.repository.run(Statement.BREAKER_BASELINE, (
                self.agent, int((self.captured - BASELINE_SECONDS) // BUCKET_SECONDS),
                int(self.captured // BUCKET_SECONDS) - 1,
            )).fetchall()
        before = self.captured - rule.window_seconds
        historical = [row for row in self._baseline if (row["bucket"] + 1) * BUCKET_SECONDS <= before]
        baseline_count = sum(row["samples"] for row in historical)
        if baseline_count < rule.minimum_baseline:
            return None
        baseline_bad = sum(row[rule.drift_metric] for row in historical)
        metric = "denied" if rule.drift_metric == "denials" else "failed"
        current_count = len(rows) + include
        observed = sum(row[metric] for row in rows) + int(metric == "denied" and include and projected_denial)
        if observed >= rule.threshold and observed * baseline_count >= rule.drift_ratio * baseline_bad * current_count:
            return Trip(rule, observed, current_count, baseline_count, baseline_bad)
        return None

    def evaluate(self, rules, *, decision_id, units=0, denied=False):
        for rule in sorted(rules, key=lambda item: item.id):
            if rule.scope == "tool" and self.action.kind != "tool":
                continue
            if rule.tool_name is not None and (self.action.kind != "tool" or rule.tool_name != self.action.name):
                continue
            rows = self._rows(rule)
            if len(rows) > WINDOW_LIMIT:
                return Trip(rule, len(rows), len(rows), overflow=True)
            include = int(not any(row["decision_id"] == decision_id for row in rows))
            if rule.detector == "behavioral_drift":
                trip = self._drift(rule, rows, denied, include)
                if trip is not None:
                    return trip
                continue
            if rule.detector == "cost_velocity":
                observed = sum(row["units"] for row in rows) + include * units
            else:
                calls = [row for row in rows if row["kind"] == self.action.kind and row["name"] == self.action.name]
                if rule.loop_match == "failures":
                    observed = sum(row["failed"] for row in calls)
                elif rule.loop_match == "operation":
                    observed = len(calls) + include
                else:
                    observed = sum(row["identical"] for row in calls) + include
            if observed >= rule.threshold:
                return Trip(rule, observed, len(rows) + include)
        return None

    def evaluate_candidate(self, manifest, decision):
        rule = match_policy_rule(manifest, self.session["approved_task"], kind=self.action.kind,
                                 name=self.action.name, target=self.action.target)
        return self.evaluate(manifest.circuit_breakers, decision_id=decision["decision_id"],
                             units=action_cost(self.action, rule.cost_units))

    def record(self, decision):
        denied = decision["decision"] == "DENY"
        if decision["decision"] not in {"ALLOW", "DENY"}:
            return
        inserted = self.repository.run(Statement.BREAKER_INSERT_COUNTER, (
            self.agent, decision["decision_id"], self.scope_key, self.signature, self.action.kind, self.action.name,
            self.captured, 0 if denied else decision["cost_units"], int(denied),
        )).rowcount
        if inserted == 1:
            bucket = int(self.captured // BUCKET_SECONDS)
            self.repository.run(Statement.BREAKER_ADD_BASELINE, (self.agent, bucket, int(denied)))
            self.repository.run(Statement.BREAKER_PRUNE_COUNTERS, (self.agent, self.captured - 300))
            self.repository.run(Statement.BREAKER_PRUNE_BASELINE, (self.agent, bucket - BASELINE_SECONDS // BUCKET_SECONDS))


def record_failure(repository, decision):
    observed = repository.run(Statement.BREAKER_FAILURE, (decision["decision_id"], decision["agent_id"])).fetchone()
    if observed is not None:
        bucket = int(observed["recorded_at"] // BUCKET_SECONDS)
        repository.run(Statement.BREAKER_BASELINE_FAILURE, (decision["agent_id"], bucket))
