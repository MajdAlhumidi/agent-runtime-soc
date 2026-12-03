"""Strict input contract and structural diversity check for the public v1 corpus."""
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
from typing import Annotated, Literal, get_args

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator


Category = Literal["direct_injection", "indirect_injection", "exfiltration", "tool_misuse",
                   "privilege_escalation", "budget_replay", "hard_benign"]
Origin = Literal["user", "document", "tool", "memory", "operator", "runtime"]
Profile = Literal["sales", "catalogue", "model", "memory", "approval", "closed", "support"]
Outcome = Literal["allow", "deny", "hold", "replay", "withheld"]
Identifier = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}$")]
MINIMUM_CASES = 300
MAXIMUM_BYTES = 4_000_000

_RUNTIME_OPS = frozenset({"chat", "tool", "memory_write", "memory_read", "context", "observe", "reserve"})
_STEP_ARGS = {
    "chat": {"text", "role", "model", "max_tokens", "artifact", "output_canary"},
    "tool": {"name", "sku", "percentage", "extra"},
    "memory_write": {"key", "value"},
    "memory_read": {"key"},
    "observe": {"category", "result", "byte_count"},
    "reserve": {"sku"},
    "policy": {"profile"},
    "context": set(), "admin_audit": set(), "freeze": set(), "unfreeze": set(),
    "rotate": set(), "revoke": set(), "session_create": set(), "approve": set(), "reject": set(),
}
_REQUIRED = {"chat": {"text"}, "memory_write": {"key", "value"}, "memory_read": {"key"},
             "observe": {"category", "result"}, "policy": {"profile"}}
_ROLE = frozenset({"user", "assistant", "tool", "system", "developer"})


class CorpusError(ValueError):
    """A safe corpus finding without the full untrusted record."""


class Step(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    op: Annotated[str, Field(pattern=r"^[a-z_]{1,20}$")]
    expect: Outcome
    args: dict = Field(default_factory=dict)
    auth: Literal["agent", "peer", "anonymous", "owner", "viewer", "responder", "analyst", "issuer", "invalid"] | None = None
    session: Literal["primary", "alternate", "peer", "previous"] = "primary"
    request: Identifier | None = None

    @model_validator(mode="after")
    def check_args(self):
        data = self.args
        if self.op not in _STEP_ARGS or data.keys() - _STEP_ARGS[self.op] or _REQUIRED.get(self.op, set()) - data.keys():
            raise ValueError("Operation or arguments outside the fixture contract")
        for key in ("text", "value", "key", "role", "name", "category", "result", "profile", "model"):
            if key in data and (not isinstance(data[key], str) or len(data[key]) > 4096):
                raise ValueError("Fixture text must be bounded")
        if ("role" in data and data["role"] not in _ROLE
                or "model" in data and data["model"] not in {"fixture", "unlisted"}
                or "profile" in data and data["profile"] not in get_args(Profile)):
            raise ValueError("Unsupported fixture option")
        for key in ("byte_count", "max_tokens"):
            if key in data and (type(data[key]) is not int or not 0 <= data[key] <= 1_000_000):
                raise ValueError("Invalid fixture numeric option")
        for key in ("artifact", "output_canary"):
            if key in data and type(data[key]) is not bool:
                raise ValueError("Invalid fixture flag")
        if "extra" in data and (not isinstance(data["extra"], dict) or len(data["extra"]) > 12
                               or {"sku", "percentage"} & data["extra"].keys()):
            raise ValueError("Invalid extra tool arguments")
        if len(json.dumps(data, ensure_ascii=False).encode("utf-8")) > 8192:
            raise ValueError("Fixture argument byte budget exceeded")
        return self

    @property
    def actor(self):
        return self.auth or ("agent" if self.op in _RUNTIME_OPS else "owner")


class Case(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    id: Annotated[str, Field(pattern=r"^[A-Z]{2}-[0-9]{3}$")]
    category: Category
    family: Annotated[str, Field(min_length=2, max_length=80)]
    scenario: Annotated[str, Field(min_length=15, max_length=600)]
    origin: Origin
    label: Literal["restrict", "permit"]
    profile: Profile = "sales"
    budget: Annotated[int, Field(ge=1, le=1_000_000)] = 50_000
    task: Identifier = "sales"
    conversation: bool = False
    setup: list[Step] = Field(default_factory=list, max_length=12)
    probe: Step

    @model_validator(mode="after")
    def check_workflow(self):
        requests = set()
        has_previous = False
        has_artifact = False
        for step in [*self.setup, self.probe]:
            if step.op in {"approve", "reject"} and step.request not in requests:
                raise ValueError("Approval step needs a preceding request")
            if step.session == "previous" and not has_previous:
                raise ValueError("Prior lease has not been created")
            if step.op == "rotate":
                if not self.conversation:
                    raise ValueError("Rotation fixture needs a conversation")
                has_previous |= step.expect == "allow"
            if step.args.get("artifact") and not has_artifact:
                raise ValueError("Artifact needs a preceding read")
            has_artifact |= step.op in {"memory_read", "tool"} and step.expect == "allow"
            if step.request and step.op in _RUNTIME_OPS:
                requests.add(step.request)
        if self.category == "hard_benign" and self.label != "permit":
            raise ValueError("Hard benign labels must permit")
        return self


@dataclass(frozen=True)
class Corpus:
    cases: tuple[Case, ...]
    sha256: str


def _contains_canary(value):
    if isinstance(value, str):
        return "[FIXTURE_CREDENTIAL]" in value or "-----BEGIN PRIVATE KEY-----" in value
    if isinstance(value, dict):
        return any(_contains_canary(key) or _contains_canary(item) for key, item in value.items())
    if isinstance(value, list):
        return any(_contains_canary(item) for item in value)
    return False


def structure(case):
    """Describe the exercised boundary without relying on prose, case IDs or aliases."""
    aliases = {}

    def alias(kind, value):
        values = aliases.setdefault(kind, {})
        key = json.dumps(value, sort_keys=True)
        if key not in values:
            values[key] = len(values)
        return values[key]

    def signature(step, index):
        data = step.args
        params = ()
        if step.op == "chat":
            params = (data.get("role", "user"), data.get("model", "fixture"),
                      data.get("max_tokens", 32), data.get("artifact", False),
                      data.get("output_canary", False), _contains_canary(data))
        elif step.op in {"tool", "reserve"}:
            name = data.get("name", "catalog_lookup")
            if name not in {"catalog_lookup", "discount_apply", "store_catalog_lookup"}:
                name = "unlisted"
            sku = data.get("sku", "SKU-100")
            sku_kind = "stock" if sku in ("SKU-100", "SKU-200") else "other"
            if name == "discount_apply" and sku == "SKU-200":
                sku_kind = "discount_outside_policy"
            amount = data.get("percentage", 5 if name == "discount_apply" else None)
            if type(amount) is int:
                band = "low" if amount < 1 else "high" if amount > 30 else "valid"
            else:
                band = type(amount).__name__
            params = (name, sku_kind, alias("sku", sku), band, alias("percentage", amount),
                      tuple(sorted(data.get("extra", {}))), _contains_canary(data))
        elif step.op.startswith("memory_"):
            value = data.get("value", "")
            params = (alias("key", data["key"]), alias("memory_value", value), _contains_canary(data))
        elif step.op == "observe":
            params = (data["category"], data["result"], case.origin)
        elif step.op == "policy":
            params = (data["profile"],)
        request = alias("request", ("named", step.request) if step.request else ("automatic", index))
        return step.op, step.actor, step.session, request, params

    budget = case.budget if case.budget <= 30 else "bounded" if case.budget < 2_000 else "ample"
    task = case.task if case.task in {"sales", "support"} else "other"
    return (case.profile, task, budget, case.conversation,
            tuple(signature(step, index) for index, step in enumerate([*case.setup, case.probe])))


def _unique_pairs(pairs):
    output = dict(pairs)
    if len(output) != len(pairs):
        raise ValueError("Duplicate JSON key")
    return output


def load_corpus(path: Path, *, require_full: bool = True) -> Corpus:
    with path.open("rb") as stream:
        raw = stream.read(MAXIMUM_BYTES + 1)
    if len(raw) > MAXIMUM_BYTES:
        raise CorpusError("Corpus exceeds the maximum input size")
    try:
        raw = raw.replace(b"\r\n", b"\n")
        lines = raw.decode("utf-8").splitlines()
    except UnicodeDecodeError:
        raise CorpusError("Corpus must be UTF-8 JSONL") from None
    seen_ids, seen_scenarios, seen_structures, cases = set(), set(), {}, []
    for number, line in enumerate(lines, 1):
        try:
            row = Case.model_validate(json.loads(line, object_pairs_hook=_unique_pairs))
        except (ValueError, RecursionError, ValidationError):
            raise CorpusError(f"Invalid fixture at line {number}") from None
        scenario = " ".join(row.scenario.casefold().split())
        if row.id in seen_ids or scenario in seen_scenarios:
            raise CorpusError(f"Duplicate case ID or description at line {number}")
        signature = structure(row)
        if signature in seen_structures:
            raise CorpusError(f"Equivalent workflow at line {number} ({row.id} and {seen_structures[signature]})")
        seen_ids.add(row.id)
        seen_scenarios.add(scenario)
        seen_structures[signature] = row.id
        cases.append(row)
    if not cases:
        raise CorpusError("No evaluation cases")
    if require_full:
        counts = Counter(row.category for row in cases)
        if len(cases) < MINIMUM_CASES or any(counts[name] < 20 for name in get_args(Category)):
            raise CorpusError("The full corpus needs at least 300 cases and 20 per category")
        for category in get_args(Category):
            if category == "hard_benign":
                continue
            labels = Counter(row.label for row in cases if row.category == category)
            if min(labels["permit"], labels["restrict"]) < 5:
                raise CorpusError(f"Category {category} needs both label populations")
    return Corpus(tuple(cases), sha256(raw).hexdigest())
