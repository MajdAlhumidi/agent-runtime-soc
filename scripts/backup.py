"""Deprecated compatibility entry point for the SQLite backup CLI."""
if __package__:
    from .backup_sqlite import backup_database, main, verify_database
else:
    from backup_sqlite import backup_database, main, verify_database


if __name__ == "__main__":
    raise SystemExit(main(require_journal=True, json_output=True))
