"""Check the source locations of required SQLite and credential safeguards."""
import ast
from pathlib import Path


CHECKS = (
    ("app/db.py", "initialize", "connection.execute", "PRAGMA journal_mode=WAL"),
    ("app/db.py", "write", "connection.execute", "BEGIN IMMEDIATE"),
    ("app/db.py", "write", "connection.commit", None),
    ("app/db.py", "write", "connection.rollback", None),
    ("app/core.py", "authenticate_agent", "hmac.compare_digest", None),
    ("app/identity.py", "authenticate_operator", "hmac.compare_digest", None),
    ("app/security.py", "equal_secret", "hmac.compare_digest", None),
)


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    modules = {path: ast.parse((root / path).read_text(encoding="utf-8"))
               for path in {check[0] for check in CHECKS}}
    for path, name, callee, argument in CHECKS:
        function = next((node for node in ast.walk(modules[path])
                         if isinstance(node, ast.FunctionDef) and node.name == name), None)
        calls = (node for node in ast.walk(function) if isinstance(node, ast.Call)) if function else ()
        match = next((call for call in calls if ast.unparse(call.func) == callee and (
            argument is None or (call.args and isinstance(call.args[0], ast.Constant)
                                 and call.args[0].value == argument)
        )), None)
        detail = callee if argument is None else f"{callee}({argument!r})"
        if match is None:
            print(f"Missing safeguard in {path}:{name}: {detail}")
            return 1
        print(f"{path}:{match.lineno} {detail}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
