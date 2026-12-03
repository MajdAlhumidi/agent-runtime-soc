"""Versioned local audit hashing and read-only chain verification."""
import hashlib
import hmac
import json
import sqlite3

from .security import now
from .storage.journal import journal_repository
from .storage.statements import Statement


GENESIS = "0" * 64
DEFAULT_CHAIN_ID = "default"
CANONICAL_VERSION = 1
_FIELDS = ("seq", "event_id", "dedup_key", "occurred_at", "event_type", "agent_id", "session_id", "decision_id", "payload")


def _encode(record):
    return json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def canonical_bytes_v1(row, previous, chain_id):
    """Freeze the logical, already redacted fields before any storage encryption."""
    return _encode({"canonical_version": 1, "chain_id": chain_id, "tenant_id": row["tenant_id"],
                    "previous_digest": previous, "record": {key: row[key] for key in _FIELDS}})


def digest_event(row, previous, *, canonical_version=0, chain_id=DEFAULT_CHAIN_ID):
    if canonical_version == 0:
        # The old wrapper used chain_version=1. Do not reinterpret its payload.
        encoded = _encode({"chain_version": 1, "previous": previous,
                           "record": {key: row[key] for key in _FIELDS}})
    elif canonical_version == 1:
        encoded = canonical_bytes_v1(row, previous, chain_id)
    else:
        raise ValueError("UNSUPPORTED_AUDIT_CANONICAL_VERSION")
    return hashlib.sha256(encoded).hexdigest()


def checkpoint(c):
    return journal_repository(c).run(Statement.AUDIT_CHECKPOINT).fetchone()


def _digest_matches(actual, expected):
    # For str operands compare_digest requires ASCII. Corruption must fail closed.
    return isinstance(actual, str) and actual.isascii() and hmac.compare_digest(actual, expected)


def _stored_digest(value):
    return isinstance(value, str) and len(value) == 64 and all(ch in "0123456789abcdef" for ch in value)


def _version_at(seq, v1_start):
    return int(v1_start is not None and seq >= v1_start)


def _record_matches(event, integrity, previous, v1_start):
    expected_version = _version_at(event["seq"], v1_start)
    if v1_start is not None:
        if integrity["canonical_version"] != expected_version or integrity["chain_id"] != DEFAULT_CHAIN_ID:
            return False
    if not _digest_matches(integrity["previous_digest"], previous):
        return False
    try:
        expected = digest_event(event, previous, canonical_version=expected_version, chain_id=DEFAULT_CHAIN_ID)
    except (IndexError, KeyError, TypeError, ValueError):
        return False
    return _digest_matches(integrity["digest"], expected)


def _v1_start(state):
    return state["canonical_v1_start_seq"] if "canonical_v1_start_seq" in state.keys() else None


def _valid_checkpoint(state, v1_start):
    baseline, last = state["baseline_seq"], state["last_seq"]
    return (type(baseline) is int and type(last) is int and 0 <= baseline <= last
            and _stored_digest(state["head_digest"])
            and (v1_start is None or (
                state["chain_id"] == DEFAULT_CHAIN_ID and type(v1_start) is int and v1_start >= 1
                and type(state["sequence_floor"]) is int and 0 <= state["sequence_floor"] < v1_start
                and (last >= v1_start or v1_start == max(last, state["sequence_floor"]) + 1))))


def journal_tail_matches(c):
    c = journal_repository(c)
    state = checkpoint(c)
    if state is None:
        return False
    v1_start = _v1_start(state)
    if not _valid_checkpoint(state, v1_start):
        return False
    event = c.run(Statement.EVENT_TAIL).fetchone()
    chain = c.run(Statement.INTEGRITY_TAIL).fetchone()
    if event is None or chain is None:
        return event is None and chain is None and state["last_seq"] == 0 and state["head_digest"] == GENESIS
    return (event["seq"] == chain["seq"] == state["last_seq"]
            and _digest_matches(chain["digest"], state["head_digest"])
            and _stored_digest(chain["previous_digest"])
            and _record_matches(event, chain, chain["previous_digest"], v1_start))


def verify_journal(c):
    """Call inside a read snapshot or write transaction; never modify the DB."""
    c = journal_repository(c)
    state = checkpoint(c)
    result = {"status": "failed", "checked_events": 0, "chain_id": DEFAULT_CHAIN_ID, "canonical_versions": [],
              "baseline_seq": state["baseline_seq"] if state and type(state["baseline_seq"]) is int else None,
              "last_seq": state["last_seq"] if state and type(state["last_seq"]) is int else None,
              "head_digest": state["head_digest"] if state and _stored_digest(state["head_digest"]) else None,
              "first_inconsistent_seq": None, "scope": "local_unanchored", "verified_at": now()}

    def failed(reason, seq=None):
        return {**result, "reason_code": reason, "first_inconsistent_seq": seq}

    if state is None:
        return failed("CHECKPOINT_MISSING")
    v1_start = _v1_start(state)
    if not _valid_checkpoint(state, v1_start):
        return failed("JOURNAL_CHECKPOINT_MISMATCH")

    orphan = c.run(Statement.EARLIEST_ORPHAN_INTEGRITY).fetchone()
    orphan_seq = orphan["seq"] if orphan else None
    invalid_orphan = orphan is not None and type(orphan_seq) is not int
    if invalid_orphan:
        orphan_seq = None
    previous, last_seq, next_v1 = GENESIS, 0, v1_start
    versions = set()
    for row in c.run(Statement.JOURNAL_SCAN):
        seq = row["seq"]
        if type(seq) is not int:
            missing = next_v1 if next_v1 is not None and next_v1 <= state["last_seq"] else None
            return failed("JOURNAL_RECORD_MISMATCH", missing)
        if seq < 1:
            return failed("JOURNAL_RECORD_MISMATCH", seq)
        first_present = min(seq, orphan_seq) if orphan_seq is not None else seq
        if next_v1 is not None and next_v1 < first_present:
            return failed("JOURNAL_SEQUENCE_GAP", next_v1)
        if orphan_seq is not None and orphan_seq < seq:
            return failed("JOURNAL_RECORD_MISMATCH", orphan_seq)
        if not _record_matches(row, row, previous, v1_start):
            return failed("JOURNAL_RECORD_MISMATCH", seq)
        version = _version_at(seq, v1_start)
        if version == 1:
            next_v1 = seq + 1
        if version not in versions:
            versions.add(version)
            result["canonical_versions"] = sorted(versions)
        previous, last_seq = row["digest"], seq
        result["checked_events"] += 1

    if orphan_seq is not None:
        if next_v1 is not None and next_v1 < orphan_seq:
            return failed("JOURNAL_SEQUENCE_GAP", next_v1)
        return failed("JOURNAL_RECORD_MISMATCH", orphan_seq)
    if last_seq < state["last_seq"]:
        missing = next_v1 if next_v1 is not None and next_v1 <= state["last_seq"] else state["last_seq"]
        return failed("JOURNAL_SEQUENCE_GAP", missing)
    if invalid_orphan:
        return failed("JOURNAL_RECORD_MISMATCH")
    if last_seq != state["last_seq"] or not _digest_matches(previous, state["head_digest"]):
        return failed("JOURNAL_CHECKPOINT_MISMATCH")
    return {**result, "status": "verified", "reason_code": "LOCAL_CHAIN_CONSISTENT"}


def initialize_journal(c):
    """Baseline versionless events using their historical digest contract."""
    c = journal_repository(c)
    if checkpoint(c) is not None:
        if verify_journal(c)["status"] != "verified":
            raise sqlite3.DatabaseError("JOURNAL_INTEGRITY_FAILED")
        return
    if c.run(Statement.INTEGRITY_EXISTS).fetchone():
        raise sqlite3.DatabaseError("JOURNAL_CHECKPOINT_MISSING")
    previous, last_seq = GENESIS, 0
    for row in c.run(Statement.JOURNAL_EVENTS):
        digest = digest_event(row, previous)
        c.run(Statement.INSERT_INTEGRITY, (row["seq"], previous, digest))
        previous, last_seq = digest, row["seq"]
    c.run(Statement.INSERT_CHECKPOINT, (last_seq, last_seq, previous, now()))


def append_integrity(c, event_id):
    """The event, versioned hash and checkpoint advance commit together."""
    c = journal_repository(c)
    state = checkpoint(c)
    row = c.run(Statement.JOURNAL_EVENT_BY_ID, (event_id,)).fetchone()
    if state is None or row is None or row["seq"] <= state["last_seq"]:
        raise sqlite3.DatabaseError("JOURNAL_SEQUENCE_INVALID")
    seq, previous = row["seq"], state["head_digest"]
    v1_start = _v1_start(state)
    if v1_start is None:
        # Legacy repositories are used by offline migrations and historical fixtures.
        digest = digest_event(row, previous)
        c.run(Statement.INSERT_INTEGRITY, (seq, previous, digest))
    else:
        if seq != max(state["last_seq"] + 1, v1_start):
            raise sqlite3.DatabaseError("JOURNAL_SEQUENCE_INVALID")
        digest = digest_event(row, previous, canonical_version=CANONICAL_VERSION, chain_id=DEFAULT_CHAIN_ID)
        c.run(Statement.INSERT_CANONICAL_INTEGRITY, (seq, previous, digest, CANONICAL_VERSION, DEFAULT_CHAIN_ID))
    c.run(Statement.ADVANCE_CHECKPOINT, (seq, digest))
