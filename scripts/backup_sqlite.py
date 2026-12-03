"""Create a private, verified snapshot of a live SQLite database."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory, mkstemp
from time import monotonic
from uuid import uuid4


AUDIT_TABLES = {"audit_checkpoint", "audit_integrity"}
SOC_TABLES = {"agents", "decisions", "events", "sessions"}


def copy_database(source: Path, destination: Path):
    """Copy to a private, exclusively created staging file."""
    deadline = monotonic() + 120

    def check_progress(status, _remaining, _total):
        if status != sqlite3.SQLITE_DONE and monotonic() >= deadline:
            raise TimeoutError("SQLite backup did not finish within 120 seconds")

    uri = source.resolve(strict=True).as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=5)) as src:
        with closing(sqlite3.connect(destination, timeout=5)) as target:
            src.backup(target, pages=256, progress=check_progress, sleep=0.05)
            # Make the backup a standalone file even when the source is in WAL mode.
            if target.execute("PRAGMA journal_mode=DELETE").fetchone()[0] != "delete":
                raise ValueError("BACKUP_JOURNAL_MODE_INVALID")


def verify_database(path, *, require_journal=True, key_provider=None, key_source=None):
    uri = Path(path).resolve(strict=True).as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=5)) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA temp_store=MEMORY")
        connection.execute("BEGIN")
        sqlite_ok = [row[0] for row in connection.execute("PRAGMA integrity_check")] == ["ok"]
        foreign_keys_ok = connection.execute("PRAGMA foreign_key_check").fetchone() is None
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
        journal = {}
        if require_journal or AUDIT_TABLES & tables or SOC_TABLES <= tables:
            if AUDIT_TABLES <= tables:
                if not __package__:
                    # A direct invocation can find the application beside the script.
                    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
                from app.audit import verify_journal

                if "storage_keys" in tables:
                    from app.crypto import KeyCache
                    from app.key_provider import LocalKeyProvider
                    from app.storage.repository import SQLiteRepository
                    from app.storage.sqlite import SQLiteEncryption, require_clean_backfill

                    require_clean_backfill(connection)
                    provider = key_provider if key_provider is not None else LocalKeyProvider.for_database(key_source or path)
                    SQLiteEncryption(connection, KeyCache(provider)).validate_keys()
                    journal = verify_journal(SQLiteRepository(connection, encrypted=True))
                else:
                    journal = verify_journal(connection)
            else:
                journal = {"status": "failed", "reason_code": "JOURNAL_TABLES_MISSING"}
        verified = sqlite_ok and foreign_keys_ok and journal.get("status", "verified") == "verified"
        return {**journal, "status": "verified" if verified else "failed", "verified": verified,
                "sqlite_check": "ok" if sqlite_ok else "failed",
                "foreign_keys": "ok" if foreign_keys_ok else "failed"}


def backup_database(source, destination, *, require_journal=True, key_provider=None):
    source = Path(source).resolve(strict=True)
    destination = Path(destination)
    if source == destination.resolve():
        raise ValueError("SOURCE_AND_DESTINATION_MUST_DIFFER")
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with TemporaryDirectory(dir=destination.parent, prefix=".soc-backup-") as staging:
        descriptor, name = mkstemp(dir=staging, suffix=".sqlite3")
        os.close(descriptor)
        snapshot = Path(name)
        copy_database(source, snapshot)
        result = verify_database(snapshot, require_journal=require_journal,
                                 key_provider=key_provider, key_source=source)
        if not result["verified"]:
            raise ValueError("BACKUP_VERIFICATION_FAILED")
        snapshot.chmod(0o600)
        # Publish only a verified copy. A filename collision cannot overwrite a backup.
        os.link(snapshot, destination)
    return {"backup_path": str(destination), **result}


def local_key_provider(directory):
    if directory is None:
        return None
    if not __package__:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from app.key_provider import LocalKeyProvider

    return LocalKeyProvider(directory)


def main(*, require_journal=False, json_output=False) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=Path(os.getenv("SOC_DB_PATH", "data/soc.sqlite3")))
    parser.add_argument('--key-dir', type=Path, help='Private local wrapping-key directory for encrypted databases')
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--output-dir", type=Path, help="Defaults to the backups directory beside the database")
    output.add_argument("--output", type=Path, help="Write to a specified new file")
    parser.add_argument("--verify-only", action="store_true", help="Verify a SOC database, including its journal")
    parser.add_argument("--require-journal", action="store_true", default=require_journal,
                        help="Require a valid SOC journal in the snapshot")
    args = parser.parse_args()
    try:
        provider = local_key_provider(args.key_dir)
        if args.verify_only:
            result = verify_database(args.db, key_provider=provider)
            print(json.dumps(result, indent=2))
            return 0 if result["verified"] else 1
        directory = args.output_dir or args.db.parent / "backups"
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        destination = args.output or directory / f"soc-{stamp}-{uuid4().hex[:12]}.sqlite3"
        result = backup_database(args.db, destination, require_journal=args.require_journal, key_provider=provider)
    except (ImportError, OSError, sqlite3.Error, ValueError):
        if json_output:
            print(json.dumps({"verified": False, "reason_code": "LOCAL_BACKUP_OR_VERIFICATION_FAILED"}))
        else:
            print("SQLite backup or verification failed", file=sys.stderr)
        return 1
    if json_output:
        print(json.dumps(result, indent=2))
    else:
        print(f"Verified backup: {destination}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
