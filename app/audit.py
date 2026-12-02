"""Transactional local journal hash chain and read-only verification.

The checkpoint lives in the same database. This detects accidental damage
and inconsistent local history, not a privileged actor able to rewrite all
storage. Existing V1 events are baselined, not retroactively authenticated.
"""
import hmac
import sqlite3
from .security import fingerprint, now
from .storage.statements import Statement
from .storage.journal import journal_repository


GENESIS = "0" * 64
_FIELDS = ("seq", "event_id", "dedup_key", "occurred_at", "event_type", "agent_id", "session_id", "decision_id", "payload")


def digest_event(row, previous):
    return fingerprint({"chain_version": 1, "previous": previous,
                        "record": {key: row[key] for key in _FIELDS}})


def checkpoint(c):
    c = journal_repository(c)
    return c.run(Statement.AUDIT_CHECKPOINT).fetchone()


def journal_tail_matches(c):
    c = journal_repository(c)
    state = checkpoint(c)
    if state is None:
        return False
    event = c.run(Statement.EVENT_TAIL).fetchone()
    chain = c.run(Statement.INTEGRITY_TAIL).fetchone()
    if event is None or chain is None:
        return event is None and chain is None and state["last_seq"] == 0 and state["head_digest"] == GENESIS
    try:
        return (event["seq"] == chain["seq"] == state["last_seq"]
                and hmac.compare_digest(chain["digest"], state["head_digest"])
                and hmac.compare_digest(chain["digest"], digest_event(event, chain["previous_digest"])))
    except (TypeError, ValueError):
        return False


def verify_journal(c):
    """Call inside a SQLite read snapshot (or a write transaction)."""
    c = journal_repository(c)
    state = checkpoint(c)
    result = {"status": "failed", "checked_events": 0,
              "baseline_seq": state["baseline_seq"] if state else None,
              "last_seq": state["last_seq"] if state else None,
              "head_digest": state["head_digest"] if state else None,
              "first_inconsistent_seq": None, "scope": "local_unanchored", "verified_at": now()}
    if state is None:
        return {**result, "reason_code": "CHECKPOINT_MISSING"}
    previous, last_seq = GENESIS, 0
    for row in c.run(Statement.JOURNAL_SCAN):
        try:
            valid = (row["previous_digest"] == previous and isinstance(row["digest"], str)
                     and hmac.compare_digest(row["digest"], digest_event(row, previous)))
        except (TypeError, ValueError):
            valid = False
        if not valid:
            return {**result, "first_inconsistent_seq": row["seq"], "reason_code": "JOURNAL_RECORD_MISMATCH"}
        previous, last_seq = row["digest"], row["seq"]
        result["checked_events"] += 1
    if (last_seq != state["last_seq"] or previous != state["head_digest"]
            or state["baseline_seq"] > last_seq
            or c.run(Statement.INTEGRITY_COUNT).fetchone()[0] != result["checked_events"]):
        return {**result, "reason_code": "JOURNAL_CHECKPOINT_MISMATCH"}
    return {**result, "status": "verified", "reason_code": "LOCAL_CHAIN_CONSISTENT"}


def initialize_journal(c):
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
    """The journal row, chain record and checkpoint advance commit together."""
    c = journal_repository(c)
    state = checkpoint(c)
    row = c.run(Statement.JOURNAL_EVENT_BY_ID, (event_id,)).fetchone()
    if state is None or row is None or row["seq"] <= state["last_seq"]:
        raise sqlite3.DatabaseError("JOURNAL_SEQUENCE_INVALID")
    seq = row["seq"]
    digest = digest_event(row, state["head_digest"])
    c.run(Statement.INSERT_INTEGRITY, (seq, state["head_digest"], digest))
    c.run(Statement.ADVANCE_CHECKPOINT, (seq, digest))
