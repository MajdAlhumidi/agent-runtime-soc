"""Verified, non-overwriting local SQLite backup. No automatic restore or upload."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
from app.audit import verify_journal
from app.security import new_id


def verify_database(path):
    path = Path(path).resolve(strict=True)
    with closing(sqlite3.connect(path.as_uri()+"?mode=ro", uri=True, timeout=5)) as c:
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys=ON")
        c.execute("BEGIN")
        sqlite_ok = c.execute("PRAGMA quick_check").fetchone()[0] == "ok"
        foreign_keys_ok = c.execute("PRAGMA foreign_key_check").fetchone() is None
        result = verify_journal(c)
        return {**result,"sqlite_check":"ok" if sqlite_ok else "failed",
                "foreign_keys":"ok" if foreign_keys_ok else "failed",
                "verified":sqlite_ok and foreign_keys_ok and result["status"]=="verified"}


def backup_database(source, destination):
    source = Path(source).resolve(strict=True)
    destination = Path(destination).resolve()
    if source == destination:
        raise ValueError("SOURCE_AND_DESTINATION_MUST_DIFFER")
    destination.parent.mkdir(parents=True, exist_ok=True)
    # Exclusive creation: never overwrite an existing database or backup.
    with destination.open("xb"):
        pass
    try:
        with closing(sqlite3.connect(source.as_uri()+"?mode=ro", uri=True, timeout=5)) as src:
            with closing(sqlite3.connect(destination, timeout=5)) as target:
                src.backup(target, pages=256, sleep=0.05)
        result = verify_database(destination)
        if not result["verified"]:
            raise ValueError("BACKUP_VERIFICATION_FAILED")
        return {"backup_path":str(destination),**result}
    except BaseException:
        # Only this exclusively-created output may be removed after failure.
        destination.unlink(missing_ok=True)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=Path(os.getenv("SOC_DB_PATH","data/soc.sqlite3")))
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()
    try:
        if args.verify_only:
            result = verify_database(args.db)
        else:
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            destination = args.output or Path("data/backups") / f"soc-{stamp}-{new_id()[:8]}.sqlite3"
            result = backup_database(args.db,destination)
    except (OSError, ValueError, sqlite3.Error):
        print(json.dumps({"verified":False,"reason_code":"LOCAL_BACKUP_OR_VERIFICATION_FAILED"}))
        return 1
    print(json.dumps(result, indent=2))
    return 0 if result["verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
