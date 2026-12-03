"""Backfill registered SQLite fields or rotate their wrapping or data keys."""
import argparse
import json
import os
from pathlib import Path
import sqlite3
import sys

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.db import Database, StoreUnavailable
from app.key_provider import INITIAL_LOCAL_KEY, KeyUnavailable, LocalKeyProvider, validate_key_id
from app.storage.migrations import MIGRATIONS
from app.storage.sqlite import rotate_keys


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=Path(os.getenv("SOC_DB_PATH", "data/soc.sqlite3")))
    parser.add_argument("--key-dir", type=Path, help="Private local key directory, also set by SOC_DATA_KEY_DIR")
    commands = parser.add_subparsers(dest="mode", required=True)
    commands.add_parser("backfill", help="Apply migration 0011 and finish legacy WAL cleanup")
    for mode in ("rewrap", "reencrypt"):
        command = commands.add_parser(mode, help=f"{mode.capitalize()} all tenant key generations")
        command.add_argument("--to-key", required=True, help="Target wrapping-key ID")
        command.add_argument("--operation-id", required=True, help="Reuse this ID when retrying the operation")
        command.add_argument("--create-key", action="store_true", help="Provision the target local KEK if absent")
    args = parser.parse_args()
    try:
        path = args.db.resolve(strict=True)
        provider = LocalKeyProvider(args.key_dir) if args.key_dir else LocalKeyProvider.for_database(path)
        database = Database(path, key_provider=provider, initial_key_id=os.getenv("SOC_DATA_KEY_ID", INITIAL_LOCAL_KEY))
        database.initialize()
        if args.mode == "backfill":
            result = {"status": "ready", "migration": MIGRATIONS[-1][0]}
        else:
            target = validate_key_id(args.to_key)
            with database.write() as connection:
                result = rotate_keys(connection, provider, mode=args.mode, target=target,
                                     operation_id=args.operation_id, create_key=args.create_key)
    except (KeyUnavailable, StoreUnavailable) as exc:
        print(json.dumps({"status": "failed", "reason_code": str(exc)}))
        return 1
    except (OSError, sqlite3.Error, ValueError):
        print(json.dumps({"status": "failed", "reason_code": "KEY_MAINTENANCE_FAILED"}))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
