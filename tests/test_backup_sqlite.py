from contextlib import closing
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "backup_sqlite.py"


def run_backup(source, output):
    return subprocess.run([sys.executable, "-I", "-S", str(SCRIPT), "--db", str(source),
                           "--output-dir", str(output)], capture_output=True, text=True, timeout=20)


def test_backup_copies_committed_wal_data_with_an_open_writer(tmp_path):
    source = tmp_path / "live.sqlite3"
    output = tmp_path / "backups"
    with closing(sqlite3.connect(source, isolation_level=None)) as writer:
        assert writer.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
        writer.execute("PRAGMA wal_autocheckpoint=0")
        writer.execute("CREATE TABLE counters (value INTEGER NOT NULL)")
        writer.execute("INSERT INTO counters VALUES(1)")
        writer.execute("BEGIN IMMEDIATE")
        writer.execute("INSERT INTO counters VALUES(2)")
        assert source.with_suffix(".sqlite3-wal").stat().st_size > 0
        result = run_backup(source, output)
        assert result.returncode == 0, result.stderr
        assert writer.in_transaction
        writer.commit()

        snapshot, = output.iterdir()
        assert re.fullmatch(r"soc-\d{8}T\d{6}Z-[0-9a-f]{12}\.sqlite3", snapshot.name)
        if os.name == "posix":
            assert stat.S_IMODE(snapshot.stat().st_mode) == 0o600
        with closing(sqlite3.connect(snapshot.as_uri() + "?mode=ro", uri=True)) as reader:
            assert reader.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            assert reader.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
            assert reader.execute("SELECT value FROM counters").fetchall() == [(1,)]
        assert writer.execute("SELECT value FROM counters").fetchall() == [(1,), (2,)]
        assert list(output.iterdir()) == [snapshot]


def test_backup_failure_leaves_no_published_snapshot(tmp_path):
    source = tmp_path / "broken.sqlite3"
    output = tmp_path / "backups"
    source.write_bytes(b"this is not a sqlite database")
    result = run_backup(source, output)
    assert result.returncode != 0
    assert not list(output.iterdir())
    assert source.read_bytes() == b"this is not a sqlite database"
