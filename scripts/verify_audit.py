"""Verify a live SQLite audit journal or a standalone backup in read-only mode."""
import argparse
import json
import os
from pathlib import Path
import sqlite3

if __package__:
    from .backup_sqlite import local_key_provider, verify_database
else:
    from backup_sqlite import local_key_provider, verify_database


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=Path(os.getenv("SOC_DB_PATH", "data/soc.sqlite3")))
    parser.add_argument("--key-dir", type=Path, help="Private local wrapping-key directory for encrypted databases")
    args = parser.parse_args()
    try:
        result = {"first_inconsistent_seq": None, **verify_database(args.db, require_journal=True, key_provider=local_key_provider(args.key_dir))}
    except (ImportError, OSError, sqlite3.Error, ValueError):
        result = {"status": "failed", "verified": False, "first_inconsistent_seq": None,
                  "reason_code": "AUDIT_VERIFICATION_UNAVAILABLE"}
    if not result["verified"] and result.get("reason_code") == "LOCAL_CHAIN_CONSISTENT":
        result["reason_code"] = "DATABASE_INTEGRITY_FAILED"
    print(json.dumps(result, indent=2, allow_nan=False))
    return 0 if result["verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
