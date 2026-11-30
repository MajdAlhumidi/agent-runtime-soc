"""Independent process-health log. Accept only predefined metadata."""
import json
import sys
from datetime import datetime, timezone


def operational_error(code: str) -> None:
    print(json.dumps({"channel": "operations", "level": "error", "code": code,
                      "timestamp": datetime.now(timezone.utc).isoformat()}),
          file=sys.stderr, flush=True)
