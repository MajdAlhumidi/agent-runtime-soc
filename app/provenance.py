"""Server-attributed provenance, monotone taint, and deterministic policy effects."""

from dataclasses import dataclass
from enum import StrEnum

from .actions import FIXTURE_MODEL, STORE_CATALOG_LOOKUP, is_mcp_tool
from .errors import SocError
from .schemas import ActionRequest, PolicyRule, TaintLabel, TrustLabel
from .security import new_id
from .storage.statements import Statement


UNTRUSTED_EXTERNAL = 1
SENSITIVE = 2
ALL_TAINT = UNTRUSTED_EXTERNAL | SENSITIVE
_LABEL_FLAGS: dict[TaintLabel, int] = {"untrusted_external": UNTRUSTED_EXTERNAL, "sensitive": SENSITIVE}


class Source(StrEnum):
    LLM_INPUT = "llm_input"
    MEMORY_INPUT = "memory_input"
    TOOL_INPUT = "tool_input"
    SDK_INPUT = "sdk_input"
    FIXTURE_MODEL = "fixture_model"
    EXTERNAL_MODEL = "external_model"
    LOCAL_TOOL = "local_tool"
    EXTERNAL_TOOL = "external_tool"
    MEMORY_WRITE = "memory_write"
    MEMORY_READ = "memory_read"


_SOURCE_MASK = {
    Source.LLM_INPUT: UNTRUSTED_EXTERNAL,
    Source.MEMORY_INPUT: UNTRUSTED_EXTERNAL,
    Source.TOOL_INPUT: UNTRUSTED_EXTERNAL,
    Source.SDK_INPUT: UNTRUSTED_EXTERNAL,
    Source.FIXTURE_MODEL: 0,
    Source.EXTERNAL_MODEL: UNTRUSTED_EXTERNAL,
    Source.LOCAL_TOOL: 0,
    Source.EXTERNAL_TOOL: UNTRUSTED_EXTERNAL,
    Source.MEMORY_WRITE: UNTRUSTED_EXTERNAL,
    Source.MEMORY_READ: UNTRUSTED_EXTERNAL | SENSITIVE,
}


def labels(mask: int) -> list[TaintLabel]:
    return [label for label, flag in _LABEL_FLAGS.items() if mask & flag]


def scope_key(session_id, conversation_digest):
    if conversation_digest is None:
        return "session", session_id
    return "conversation", conversation_digest


def session_mask(session) -> int:
    mask = session["taint_mask"]
    if type(mask) is not int or not 0 <= mask <= ALL_TAINT:
        raise SocError("PROVENANCE_STATE_UNAVAILABLE", 503)
    return mask


@dataclass(frozen=True)
class Evidence:
    provenance_id: str
    source: Source
    mask: int
    entered_session: bool
    parent_id: str | None = None

    @property
    def trust_labels(self) -> list[TrustLabel]:
        if self.mask:
            return [*labels(self.mask)]
        return ["trusted"]

    def context_mask(self, current: int) -> int:
        return current | self.mask if self.entered_session else current

    def details(self):
        fields = {"provenance_id": self.provenance_id, "source": self.source.value,
                  "labels": self.trust_labels, "entered_session": self.entered_session}
        if self.parent_id is not None:
            fields["parent_provenance_id"] = self.parent_id
        return fields


def evidence(source: Source, *, sensitive=False, inherited=0, entered=True, parent_id=None) -> Evidence:
    mask = _SOURCE_MASK[source] | inherited | (SENSITIVE if sensitive else 0)
    return Evidence(new_id(), source, mask, entered, parent_id)


def request_evidence(action: ActionRequest, *, sensitive: bool) -> Evidence | None:
    if action.kind == "llm":
        return evidence(Source.LLM_INPUT, sensitive=sensitive)
    if action.kind == "memory" and action.name == "memory_write":
        return evidence(Source.MEMORY_INPUT, sensitive=sensitive)
    if sensitive:
        source = Source.MEMORY_INPUT if action.kind == "memory" else Source.TOOL_INPUT
        return evidence(source, sensitive=True)
    return None


def store_evidence(c, session, record: Evidence, event_id: str):
    previous = session_mask(session)
    active = record.context_mask(previous)
    if active != previous:
        key = scope_key(session["session_id"], session["conversation_digest"])
        merged = c.run(Statement.MERGE_TAINT, (active, session["agent_id"], *key)).rowcount
        if merged != 1:
            raise SocError("PROVENANCE_STATE_UNAVAILABLE", 503)
    c.run(Statement.INSERT_PROVENANCE, (session["session_id"], record.provenance_id, event_id, record.source.value,
                                       record.mask, active, int(record.entered_session), record.parent_id))


def external_egress(kind: str, name: str, target: str) -> bool:
    return ((kind == "llm" and target != FIXTURE_MODEL)
            or (kind == "tool" and (name == STORE_CATALOG_LOOKUP or is_mcp_tool(name))))


def taint_relevance(rule: PolicyRule, *, outbound: bool) -> int:
    # A new external-origin flag cannot change an unconditional local rule.
    return ALL_TAINT if outbound or rule.taint_conditions else SENSITIVE


def taint_context_changed(decision, current: int) -> bool:
    return bool((decision["taint_mask"] ^ current) & decision["taint_relevance"])


@dataclass(frozen=True)
class TaintRestriction:
    decision: str
    reason: str


def policy_restriction(rule: PolicyRule, mask: int, *, outbound: bool) -> TaintRestriction | None:
    trifecta = outbound and mask == ALL_TAINT
    if trifecta and rule.lethal_trifecta != "require_approval":
        return TaintRestriction("DENY", "TAINT_TRIFECTA_DENIED")
    needs_approval = False
    for condition in rule.taint_conditions:
        if all(mask & _LABEL_FLAGS[label] for label in condition.when_all):
            if condition.effect == "deny":
                return TaintRestriction("DENY", "TAINT_POLICY_DENIED")
            needs_approval = True
    if trifecta:
        return TaintRestriction("REQUIRE_APPROVAL", "TAINT_TRIFECTA_APPROVAL_REQUIRED")
    if needs_approval:
        return TaintRestriction("REQUIRE_APPROVAL", "TAINT_APPROVAL_REQUIRED")
    return None
