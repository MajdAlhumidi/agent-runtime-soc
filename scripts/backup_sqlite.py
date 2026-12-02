"""Create a private, integrity-checked snapshot of a live SQLite database."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
import os
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory, mkstemp
from time import monotonic
from uuid import uuid4


def copy_and_check(source: Path, destination: Path):
    """Copy to a private, exclusively created destination."""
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
            if target.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                raise ValueError("BACKUP_INTEGRITY_CHECK_FAILED")


def backup_sqlite(source: Path, output_dir: Path) -> Path:
    output_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    destination = output_dir / f"soc-{stamp}-{uuid4().hex[:12]}.sqlite3"
    with TemporaryDirectory(dir=output_dir, prefix=".soc-backup-") as staging:
        descriptor, name = mkstemp(dir=staging, suffix=".sqlite3")
        os.close(descriptor)
        snapshot = Path(name)
        copy_and_check(source, snapshot)
        snapshot.chmod(0o600)
        # Publish only a verified copy. A filename collision cannot overwrite a backup.
        os.link(snapshot, destination)
    return destination


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=Path(os.getenv("SOC_DB_PATH", "data/soc.sqlite3")))
    parser.add_argument("--output-dir", type=Path, help="Defaults to the backups directory beside the database")
    args = parser.parse_args()
    try:
        destination = backup_sqlite(args.db, args.output_dir or args.db.parent / "backups")
    except (OSError, sqlite3.Error, ValueError):
        print("SQLite backup failed", file=sys.stderr)
        return 1
    print(f"Verified backup: {destination}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
