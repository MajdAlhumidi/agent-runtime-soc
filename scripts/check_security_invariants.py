"""Check source locations of transaction, identity, and tenant safeguards."""
import ast
from pathlib import Path
import re


CHECKS = (
    ("app/db.py", "initialize", "connection.execute", "PRAGMA journal_mode=WAL"),
    ("app/db.py", "write", "connection.execute", "BEGIN IMMEDIATE"),
    ("app/db.py", "write", "connection.commit", None),
    ("app/db.py", "write", "connection.rollback", None),
    ("app/db.py", "write", "operational_error", "AUDIT_OR_STORE_WRITE_FAILED"),
    ("app/db.py", "read_store", "connection.execute", "PRAGMA query_only=ON"),
    ("app/core.py", "authorize", "self.db.write_store", None),
    ("app/core.py", "authenticate_agent", "hmac.compare_digest", None),
    ("app/identity.py", "authenticate_operator", "hmac.compare_digest", None),
    ("app/security.py", "equal_secret", "hmac.compare_digest", None),
    ("app/audit.py", "verify_journal", "hmac.compare_digest", None),
    ("app/storage/repository.py", "__init__", "current_tenant", None),
)
MIGRATION_PATH = "app/storage/migrations/__init__.py"
MIGRATION_TRANSACTION = (
    ("connection.execute", "PRAGMA foreign_keys=OFF"),
    ("connection.execute", "BEGIN IMMEDIATE"),
    ("connection.execute", "PRAGMA foreign_key_check"),
    ("connection.commit", None),
    ("connection.execute", "PRAGMA foreign_keys=ON"),
)
AUDIT_FIELDS = ("seq", "event_id", "dedup_key", "occurred_at", "event_type",
                "agent_id", "session_id", "decision_id", "payload")
RAW_SQL_METHODS = {"execute", "executescript", "executemany"}


def find_call(tree, name, callee, argument):
    function = next((node for node in ast.walk(tree)
                     if isinstance(node, ast.FunctionDef) and node.name == name), None)
    calls = (node for node in ast.walk(function) if isinstance(node, ast.Call)) if function else ()
    return next((call for call in calls if ast.unparse(call.func) == callee and (
        argument is None or (call.args and isinstance(call.args[0], ast.Constant)
                             and call.args[0].value == argument)
    )), None)


def check_call(modules, path, name, callee, argument):
    call = find_call(modules[path], name, callee, argument)
    detail = callee if argument is None else f"{callee}({argument!r})"
    if call is None:
        raise ValueError(f"Missing safeguard in {path}:{name}: {detail}")
    print(f"{path}:{call.lineno} {detail}")
    return call.lineno


def check_runtime_storage(modules):
    for path, module in modules.items():
        if path == "app/db.py" or path.startswith("app/storage/"):
            continue
        for node in ast.walk(module):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                continue
            method = node.func.attr
            receiver = ast.unparse(node.func.value)
            if method in RAW_SQL_METHODS or (
                method in {"connect", "read", "write"} and (receiver == "db" or receiver.endswith(".db"))
            ):
                raise ValueError(f"Raw SQLite access outside storage in {path}:{node.lineno}")
    print("All runtime modules use the storage interface")


def check_statement_scope(module):
    catalog = next(node for node in module.body if isinstance(node, ast.ClassDef) and node.name == "Statement")
    for node in catalog.body:
        if isinstance(node, ast.Assign):
            sql = ast.literal_eval(node.value)
            if not re.search(r"\?1\b", sql) or not re.search(r"\btenant_id\b", sql):
                raise ValueError(f"Unscoped repository statement at app/storage/statements.py:{node.lineno}")
    print("Every runtime SQL statement binds a server tenant parameter")


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    modules = {path.relative_to(root).as_posix(): ast.parse(path.read_text(encoding="utf-8"))
               for path in (root / "app").rglob("*.py")}
    try:
        for check in CHECKS:
            check_call(modules, *check)
        migration_locations = [check_call(modules, MIGRATION_PATH, "run_migrations", callee, argument)
                               for callee, argument in MIGRATION_TRANSACTION]
        if migration_locations != sorted(migration_locations):
            raise ValueError("Foreign-key mode, transaction, validation, and commit order changed")
        fields = next(node.value for node in modules["app/audit.py"].body if isinstance(node, ast.Assign)
                      and any(isinstance(target, ast.Name) and target.id == "_FIELDS" for target in node.targets))
        if ast.literal_eval(fields) != AUDIT_FIELDS:
            raise ValueError("Legacy audit digest fields changed")
        check_runtime_storage(modules)
        check_statement_scope(modules["app/storage/statements.py"])
    except ValueError as exc:
        print(exc)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
