"""Transactional local journal hash chain and read-only verification.

The checkpoint lives in the same database. This detects accidental damage
and inconsistent local history, not a privileged actor able to rewrite all
storage. Existing V1 events are baselined, not retroactively authenticated.
"""
import hmac
import sqlite3
from .security import fingerprint, now


GENESIS = "0" * 64
_FIELDS = ("seq", "event_id", "dedup_key", "occurred_at", "event_type", "agent_id", "session_id", "decision_id", "payload")


def digest_event(row, previous):
    return fingerprint({"chain_version": 1, "previous": previous,
                        "record": {key: row[key] for key in _FIELDS}})


def checkpoint(c):
    return c.execute("SELECT * FROM audit_checkpoint WHERE singleton=1").fetchone()


def journal_tail_matches(c):
    state = checkpoint(c)
    if state is None:
        return False
    event = c.execute("SELECT * FROM events ORDER BY seq DESC LIMIT 1").fetchone()
    chain = c.execute("SELECT * FROM audit_integrity ORDER BY seq DESC LIMIT 1").fetchone()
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
    state = checkpoint(c)
    result = {"status": "failed", "checked_events": 0,
              "baseline_seq": state["baseline_seq"] if state else None,
              "last_seq": state["last_seq"] if state else None,
              "head_digest": state["head_digest"] if state else None,
              "first_inconsistent_seq": None, "scope": "local_unanchored", "verified_at": now()}
    if state is None:
        return {**result, "reason_code": "CHECKPOINT_MISSING"}
    previous, last_seq = GENESIS, 0
    for row in c.execute("""SELECT e.*,j.previous_digest,j.digest FROM events e
                             LEFT JOIN audit_integrity j USING(seq) ORDER BY e.seq"""):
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
            or c.execute("SELECT COUNT(*) FROM audit_integrity").fetchone()[0] != result["checked_events"]):
        return {**result, "reason_code": "JOURNAL_CHECKPOINT_MISMATCH"}
    return {**result, "status": "verified", "reason_code": "LOCAL_CHAIN_CONSISTENT"}


def initialize_journal(c):
    if checkpoint(c) is not None:
        if verify_journal(c)["status"] != "verified":
            raise sqlite3.DatabaseError("JOURNAL_INTEGRITY_FAILED")
        return
    if c.execute("SELECT 1 FROM audit_integrity LIMIT 1").fetchone():
        raise sqlite3.DatabaseError("JOURNAL_CHECKPOINT_MISSING")
    previous, last_seq = GENESIS, 0
    for row in c.execute("SELECT * FROM events ORDER BY seq"):
        digest = digest_event(row, previous)
        c.execute("INSERT INTO audit_integrity VALUES(?,?,?)", (row["seq"], previous, digest))
        previous, last_seq = digest, row["seq"]
    c.execute("INSERT INTO audit_checkpoint VALUES(1,?,?,?,?)", (last_seq, last_seq, previous, now()))


def append_integrity(c, seq):
    """The journal row, chain record and checkpoint advance commit together."""
    state = checkpoint(c)
    row = c.execute("SELECT * FROM events WHERE seq=?", (seq,)).fetchone()
    if state is None or row is None or seq <= state["last_seq"]:
        raise sqlite3.DatabaseError("JOURNAL_SEQUENCE_INVALID")
    digest = digest_event(row, state["head_digest"])
    c.execute("INSERT INTO audit_integrity VALUES(?,?,?)", (seq, state["head_digest"], digest))
    c.execute("UPDATE audit_checkpoint SET last_seq=?,head_digest=? WHERE singleton=1", (seq, digest))
