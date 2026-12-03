from contextlib import closing
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "backup_sqlite.py"


def run_backup(source, output, *flags, encrypted=False):
    python_flags = ["-I"] if encrypted else ["-I", "-S"]
    return subprocess.run([sys.executable, *python_flags, str(SCRIPT), "--db", str(source),
                           "--output-dir", str(output), *flags], capture_output=True, text=True, timeout=20)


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
        strict = tmp_path / "strict"
        assert run_backup(source, strict, "--require-journal").returncode != 0
        assert not list(strict.iterdir())


def test_backup_failure_leaves_no_published_snapshot(tmp_path):
    source = tmp_path / "broken.sqlite3"
    output = tmp_path / "backups"
    source.write_bytes(b"this is not a sqlite database")
    result = run_backup(source, output)
    assert result.returncode != 0
    assert not list(output.iterdir())
    assert source.read_bytes() == b"this is not a sqlite database"


def test_backup_cli_verifies_soc_journal_before_publishing(environment, tmp_path):
    client, admin, core = environment
    recorded = client.get("/admin/audit/verify", headers=admin).json()["head_digest"]
    output = tmp_path / "verified"
    created = run_backup(core.db.path, output, "--require-journal", encrypted=True)
    assert created.returncode == 0, created.stderr
    snapshot, = output.iterdir()
    verified = subprocess.run([sys.executable, "-I", str(SCRIPT), "--verify-only", "--db", str(snapshot),
                               "--key-dir", str(core.db.key_provider.directory)],
                              capture_output=True, text=True, timeout=20)
    assert verified.returncode == 0, verified.stderr
    report = json.loads(verified.stdout)
    assert report["head_digest"] == recorded
    assert report["verified"] and report["sqlite_check"] == report["foreign_keys"] == "ok"

    # SQLite integrity alone cannot detect a changed application journal checkpoint.
    with core.db.write() as connection:
        connection.execute("UPDATE audit_checkpoint SET head_digest=?", ("f" * 64,))
    rejected = tmp_path / "rejected"
    assert run_backup(core.db.path, rejected, encrypted=True).returncode != 0
    assert not list(rejected.iterdir())
