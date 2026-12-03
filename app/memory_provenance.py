"""Lease-bound memory addresses and gateway-attributed write evidence."""
import base64
from dataclasses import dataclass, field
import hmac
import json

from .delegation import MEMORY_TARGET, is_delegated
from .errors import SocError
from .mcp_registry import injection_signals
from .provenance import ALL_TAINT, UNTRUSTED_EXTERNAL, labels
from .security import canonical_json, fingerprint
from .storage.tenant import current_tenant


def requires_memory_lease(session):
    return is_delegated(session) or ("bind_memory" in session.keys() and session["bind_memory"] == 1)


def memory_lease_token(signing_key, agent_id, session_id):
    scope = canonical_json([current_tenant(), agent_id, session_id]).encode("utf-8")
    proof = base64.urlsafe_b64encode(hmac.digest(signing_key, scope, "sha256")).decode("ascii").rstrip("=")
    return f"mlk_{session_id}.{proof}"


def memory_lease_matches(signing_key, session, provided, *, require=False):
    if not require and not requires_memory_lease(session):
        return provided is None
    return (isinstance(provided, str) and len(provided) == 80 and provided.isascii()
            and hmac.compare_digest(provided, memory_lease_token(signing_key, session["agent_id"], session["session_id"])))


@dataclass(frozen=True, slots=True)
class MemoryAddress:
    agent_id: str
    session_id: str
    namespace: str = field(repr=False)
    key: str = field(repr=False)

    @classmethod
    def for_claim(cls, row, key, authority):
        namespace = MEMORY_TARGET if authority is None else canonical_json(
            [MEMORY_TARGET, authority.issuer_id, authority.subject]
        )
        return cls(row["agent_id"], row["session_id"], namespace, key)

    def parameters(self):
        return self.agent_id, self.session_id, self.namespace, self.key

    def binding(self, value):
        return fingerprint([*self.parameters(), value])


def write_attribution(address, row, principal, record, value):
    return canonical_json({
        "source": record.source.value,
        "source_ref": row["decision_id"],
        "writer_actor_id": principal.key_id,
        "writer_agent_id": address.agent_id,
        "writer_session_id": address.session_id,
        "revision": record.provenance_id,
        "trust_mask": record.mask,
        "entry_binding": address.binding(value),
    })


def memory_metadata(provenance_id, classification, mask, expires_at=None, source_ref=None):
    return {"provenance_id": provenance_id, "revision": provenance_id, "classification": classification,
            "trust_labels": labels(mask),
            **({"expires_at": expires_at} if expires_at is not None else {}),
            **({"source_ref": source_ref} if source_ref is not None else {})}


def read_metadata(item, address):
    if "write_provenance" not in item.keys() or item["write_provenance"] is None:
        # Pre-0013 records keep their original provenance ID and never gain trust.
        expires_at = item["expires_at"] if "expires_at" in item.keys() else None
        return memory_metadata(item["provenance_id"], item["classification"], UNTRUSTED_EXTERNAL, expires_at)
    try:
        attribution = json.loads(item["write_provenance"])
        mask, source_ref = attribution["trust_mask"], attribution["source_ref"]
        if (attribution["source"] != "memory_write" or attribution["revision"] != item["parent_provenance_id"]
                or attribution["writer_agent_id"] != address.agent_id
                or attribution["writer_session_id"] != address.session_id
                or type(mask) is not int or mask not in (UNTRUSTED_EXTERNAL, ALL_TAINT)
                or not isinstance(source_ref, str) or not hmac.compare_digest(
                    attribution["entry_binding"], address.binding(item["value"]))):
            raise ValueError
    except (ValueError, KeyError, TypeError):
        raise SocError("MEMORY_PROVENANCE_UNAVAILABLE", 503) from None
    return memory_metadata(item["provenance_id"], item["classification"], mask, item["expires_at"], source_ref)


def record_memory_signal(core, repository, row, principal, value, metadata, operation):
    signals = injection_signals(value[:4096])
    if signals:
        core.events.append(repository, event_type="memory.poisoning_signal", source="memory_gateway",
            actor_type="agent", actor_id=principal.key_id, agent_id=row["agent_id"], session_id=row["session_id"],
            task_id=row["task_id"], decision_id=row["decision_id"], policy_version=row["policy_version"],
            details={"operation": operation, "signals": signals, "provenance_id": metadata["provenance_id"],
                     **({"source_ref": metadata["source_ref"]} if "source_ref" in metadata else {})})
