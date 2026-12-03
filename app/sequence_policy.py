"""Bounded predicates over committed, server-attributed gateway steps."""
import hmac
from dataclasses import dataclass
from enum import StrEnum
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .security import fingerprint, now
from .storage.statements import Statement


MAX_WINDOW_SECONDS = 900
MAX_HISTORY_EVENTS = 64
MAX_PREDICATES = 4
MAX_ORDERED_STEPS = 3


class Step(StrEnum):
    CLAIMED = "claimed"
    DENIED = "denied"
    FAILED = "failed"
    CATALOGUE_READ = "catalogue_read"
    MEMORY_READ = "memory_read"
    SENSITIVE_ACCESS = "sensitive_access"


# Stored by migration 0008. New step types must use a fresh bit.
STEP_BITS = {
    Step.CLAIMED: 1, Step.DENIED: 2, Step.FAILED: 4,
    Step.CATALOGUE_READ: 8, Step.MEMORY_READ: 16, Step.SENSITIVE_ACCESS: 32,
}


class _Predicate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    window_seconds: int = Field(strict=True, ge=1, le=MAX_WINDOW_SECONDS)
    effect: Literal["deny", "require_approval"]


class OrderedPredicate(_Predicate):
    predicate: Literal["ordered"]
    steps: list[Step] = Field(min_length=1, max_length=MAX_ORDERED_STEPS)


class CountPredicate(_Predicate):
    predicate: Literal["count"]
    steps: list[Step] = Field(min_length=1, max_length=len(Step))
    at_least: int = Field(strict=True, ge=1, le=MAX_HISTORY_EVENTS)

    @model_validator(mode="after")
    def distinct_steps(self):
        if len(set(self.steps)) != len(self.steps):
            raise ValueError("Count predicate steps must be distinct")
        return self


class SequencePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    predicates: list[Annotated[OrderedPredicate | CountPredicate, Field(discriminator="predicate")]] = Field(
        min_length=1, max_length=MAX_PREDICATES,
    )


@dataclass(frozen=True)
class SequenceRestriction:
    decision: Literal["DENY", "REQUIRE_APPROVAL"]
    reason: str
    binding: str | None = None


def history_scope(session) -> str:
    conversation = session["conversation_digest"]
    return f"c:{conversation}" if conversation is not None else f"s:{session['session_id']}"


def binding_matches(stored: str | None, current: str | None) -> bool:
    if stored is None or current is None:
        return stored is current
    return hmac.compare_digest(stored, current)


def _witness(predicate: OrderedPredicate | CountPredicate, events, cutoff):
    if predicate.predicate == "count":
        steps = sum(STEP_BITS[step] for step in predicate.steps)
        matches = [seq for seq, occurred_at, flags in events if occurred_at >= cutoff and flags & steps]
        return matches[-predicate.at_least:] if len(matches) >= predicate.at_least else []

    # Match a subsequence from newest to oldest to bind the most recent evidence.
    wanted = [STEP_BITS[step] for step in reversed(predicate.steps)]
    matches = []
    for seq, occurred_at, flags in reversed(events):
        if occurred_at >= cutoff and flags & wanted[len(matches)]:
            matches.append(seq)
            if len(matches) == len(wanted):
                return matches[::-1]
    return []


class SequenceHistory:
    """Lazy, shared history snapshot for effective and candidate evaluations."""

    def __init__(self, repository, session):
        self._repository = repository
        self._session = session
        self._events = None

    def evaluate(self, policy: SequencePolicy | None) -> SequenceRestriction | None:
        if policy is None:
            return None
        if self._events is None:
            self._captured = now()
            rows = self._repository.run(Statement.SEQUENCE_HISTORY, (
                self._session["agent_id"], history_scope(self._session),
                self._captured - MAX_WINDOW_SECONDS, self._captured, MAX_HISTORY_EVENTS + 1,
            )).fetchall()
            self._overflow_at = rows[-1][1] if len(rows) > MAX_HISTORY_EVENTS else None
            self._events = sorted(tuple(row) for row in rows[:MAX_HISTORY_EVENTS])

        review = []
        for index, predicate in enumerate(policy.predicates):
            cutoff = self._captured - predicate.window_seconds
            if self._overflow_at is not None and self._overflow_at >= cutoff:
                return SequenceRestriction("DENY", "SEQUENCE_HISTORY_LIMIT")
            witness = _witness(predicate, self._events, cutoff)
            if witness and predicate.effect == "deny":
                return SequenceRestriction("DENY", "SEQUENCE_POLICY_DENIED")
            if witness:
                review.append((index, witness))
        if review:
            return SequenceRestriction("REQUIRE_APPROVAL", "SEQUENCE_APPROVAL_REQUIRED", fingerprint(review))
        return None
