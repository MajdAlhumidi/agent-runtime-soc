"""Check source locations of transaction, identity, and tenant safeguards."""
import ast
from pathlib import Path
import re
import subprocess
import sys


CHECKS = (
    ("app/db.py", "initialize", "connection.execute", "PRAGMA journal_mode=WAL"),
    ("app/db.py", "write", "connection.execute", "BEGIN IMMEDIATE"),
    ("app/db.py", "write", "connection.commit", None),
    ("app/db.py", "write", "connection.rollback", None),
    ("app/db.py", "write", "operational_error", "AUDIT_OR_STORE_WRITE_FAILED"),
    ("app/db.py", "read_store", "connection.execute", "PRAGMA query_only=ON"),
    ("app/core.py", "authorize", "self.db.write_store", None),
    ("app/core.py", "_sync_credential_references", "self.db.write_store", None),
    ("app/credential_broker.py", "resolve", "hmac.compare_digest", None),
    ("app/credential_broker.py", "resolve", "private_transport", None),
    ("app/gateways/llm.py", "complete", "self.core.broker.resolve", None),
    ("app/gateways/llm.py", "bounded_upstream", "request.credential.authorization_headers", None),
    ("app/gateways/llm.py", "bounded_upstream", "private_transport", None),
    ("app/gateways/tools.py", "_call_catalogue", "self.core.broker.resolve", None),
    ("app/gateways/tools.py", "_call_catalogue", "self.core.claim_active", None),
    ("app/gateways/catalogue.py", "lookup", "credential.authorization_headers", None),
    ("app/gateways/catalogue.py", "lookup", "private_transport", None),
    ("app/analyst.py", "summarize", "core.broker.resolve", None),
    ("app/core.py", "_decision_event", "record_evaluation", None),
    ("app/core.py", "set_policy", "shadowed_digest", None),
    ("app/governance.py", "activate_draft", "shadowed_digest", None),
    ("app/governance.py", "activate_draft", "require_shadow_binding", None),
    ("app/shadow.py", "select_candidate", "core.db.write_store", None),
    ("app/shadow.py", "stop_candidate", "core.db.write_store", None),
    ("app/shadow_report.py", "build_shadow_report", "core.db.read_store", None),
    ("app/shadow_report.py", "build_shadow_report", "require_capability", None),
    ("app/core.py", "authenticate_agent", "hmac.compare_digest", None),
    ("app/identity.py", "authenticate_operator", "hmac.compare_digest", None),
    ("app/security.py", "equal_secret", "hmac.compare_digest", None),
    ("app/audit.py", "_digest_matches", "hmac.compare_digest", None),
    ("app/audit.py", "verify_journal", "_digest_matches", None),
    ("app/audit.py", "digest_event", "canonical_bytes_v1", None),
    ("app/db.py", "verify_integrity", "self.read_store", None),
    ("app/db.py", "verify_integrity", "repository.begin_snapshot", None),
    ("app/main.py", "audit_integrity", "operator_active", None),
    ("app/main.py", "audit_integrity", "db.verify_integrity", None),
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
                     if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name), None)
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


def check_shadow_evidence(module):
    evaluator = next(node for node in module.body
                     if isinstance(node, ast.FunctionDef) and node.name == "record_evaluation")
    operations = [call for call in ast.walk(evaluator) if isinstance(call, ast.Call)]
    statements = [ast.unparse(call.args[0]) for call in operations
                  if ast.unparse(call.func) == "repository.run"]
    if statements != ["Statement.ACTIVE_POLICY_SHADOW"]:
        raise ValueError("Shadow evaluation may only read the bound candidate and append evidence")
    append = next(call for call in operations if ast.unparse(call.func) == "core.events.append")
    event = {argument.arg: argument.value for argument in append.keywords}
    fields = {ast.literal_eval(key) for key in event["details"].keys if key is not None}
    extra = [value for key, value in zip(event["details"].keys, event["details"].values) if key is None]
    if (len(extra) != 3 or not all(isinstance(item, ast.IfExp) and ast.literal_eval(item.orelse) == {}
                                   for item in extra)
            or ast.literal_eval(extra[0].body) != {"delegated": True}
            or ast.unparse(extra[1].body) != "{'candidate_risk': candidate_risk}"
            or ast.unparse(extra[2].body) != "{'circuit_breaker': candidate_trip.evidence()}"):
        raise ValueError("Shadow extras must be limited to delegation, tier, and breaker evidence")
    if (ast.literal_eval(event["event_type"]) != "policy.shadow_evaluated"
            or ast.literal_eval(event["source"]) != "policy_shadow"
            or ast.literal_eval(event["actor_type"]) != "service"
            or fields != {"kind", "action", "effective_version", "effective_result", "effective_reason_code",
                          "candidate_version", "would_be_decision", "taint"}
            or {"actor_id", "request_id", "decision"} & event.keys()):
        raise ValueError("Shadow evidence exposes data outside the approved envelope")
    if any(isinstance(node, ast.Attribute) and ast.unparse(node) in {"action.arguments", "action.target"}
           for node in ast.walk(evaluator)):
        raise ValueError("Shadow evaluation must keep action data out of evidence")
    print("Shadow evaluation reads the selected manifest and emits only scoped evidence")


def check_broker_boundary(modules):
    for path, module in modules.items():
        if path.startswith("app/gateways/") or path == "app/analyst.py":
            for node in ast.walk(module):
                if isinstance(node, ast.Attribute) and node.attr == "upstream_key":
                    raise ValueError(f"Gateway reads the static upstream key in {path}:{node.lineno}")
    gate = (
        ("app/gateways/llm.py", "complete", "self.core.authorize", "self.core.broker.resolve"),
        ("app/gateways/tools.py", "call", "self.core.authorize", "self._call_catalogue"),
        ("app/gateways/tools.py", "_call_catalogue", "self.core.claim_active", "lookup"),
    )
    for path, function, precheck, dispatch in gate:
        if check_call(modules, path, function, precheck, None) >= check_call(modules, path, function, dispatch, None):
            raise ValueError(f"Credential dispatch moved ahead of the authorization check in {path}:{function}")


def check_offline_evaluation(root, modules):
    for path, module in modules.items():
        for item in ast.walk(module):
            imports = (item.module or "",) if isinstance(item, ast.ImportFrom) else (
                tuple(name.name for name in item.names) if isinstance(item, ast.Import) else ()
            )
            if any(name == "eval" or name.startswith("eval.") for name in imports):
                raise ValueError(f"Offline harness imported by the live runtime at {path}:{item.lineno}")
    runner_path = "eval/runner.py"
    runner = ast.parse((root / runner_path).read_text(encoding="utf-8"))
    check_call({runner_path: runner}, runner_path, "run_cases", "_network_disabled", None)
    check_call({runner_path: runner}, runner_path, "step", "_side_effect_delta", None)


def migration_registrations(modules):
    return next(node.value.elts for node in modules[MIGRATION_PATH].body if isinstance(node, ast.Assign)
                and any(isinstance(target, ast.Name) and target.id == "MIGRATIONS" for target in node.targets))


def check_versioned_audit(root, modules):
    registrations = migration_registrations(modules)
    versions = [ast.literal_eval(registration.elts[0]) for registration in registrations]
    if versions[:5] != ["0001", "0002", "0003", "0004", "0005"] or ast.unparse(registrations[4].elts[2]) != "v0005.apply":
        raise ValueError("Audit version migration must follow the existing installation history")

    event_path = "app/events.py"
    tail = check_call(modules, event_path, "append", "journal_tail_matches", None)
    append = check_call(modules, event_path, "append", "append_integrity", None)
    if tail >= append:
        raise ValueError("Audit tail verification must precede the integrity append")

    audit = modules["app/audit.py"]
    writer = next(node for node in audit.body if isinstance(node, ast.FunctionDef) and node.name == "append_integrity")
    statements = sorted((call.lineno, ast.unparse(call.args[0])) for call in ast.walk(writer)
                        if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                        and call.func.attr == "run" and call.args)
    writes = [name for _, name in statements
              if name in {"Statement.INSERT_CANONICAL_INTEGRITY", "Statement.ADVANCE_CHECKPOINT"}]
    if writes != ["Statement.INSERT_CANONICAL_INTEGRITY", "Statement.ADVANCE_CHECKPOINT"]:
        raise ValueError("Live audit appends must write versioned integrity before advancing the checkpoint")

    paths = ("scripts/verify_audit.py", "scripts/backup_sqlite.py")
    offline = {path: ast.parse((root / path).read_text(encoding="utf-8")) for path in paths}
    check_call(offline, paths[0], "main", "verify_database", None)
    check_call(offline, paths[1], "verify_database", "connection.execute", "BEGIN")
    check_call(offline, paths[1], "verify_database", "verify_journal", None)
    reader = next(node for node in offline[paths[1]].body
                  if isinstance(node, ast.FunctionDef) and node.name == "verify_database")
    if not any(isinstance(node, ast.Constant) and node.value == "?mode=ro" for node in ast.walk(reader)):
        raise ValueError("Offline journal verification must open SQLite read-only")
    print("Versioned journal appends precede checkpoint updates, and offline verification uses a read-only snapshot")


def statement_line(function, statement):
    for call in ast.walk(function):
        if (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and call.func.attr == "run"
                and call.args and ast.unparse(call.args[0]) == "Statement." + statement):
            return call.lineno
    raise ValueError(f"Missing repository operation in {function.name}: {statement}")


def check_dlp_boundaries(modules):
    registrations = migration_registrations(modules)
    if len(registrations) < 6 or (ast.literal_eval(registrations[5].elts[0]),
                                 ast.unparse(registrations[5].elts[2])) != ("0006", "v0006.apply"):
        raise ValueError("DLP policy storage must follow the versioned audit migration")

    core_path = "app/core.py"
    authorizer = next(node for node in ast.walk(modules[core_path])
                      if isinstance(node, ast.FunctionDef) and node.name == "authorize")
    fingerprint = find_call(modules[core_path], "authorize", "fingerprint", None)
    if fingerprint is None or not fingerprint.args or not isinstance(fingerprint.args[0], ast.Dict):
        raise ValueError("The decision fingerprint must bind a canonical action record")
    bindings = {key.value: ast.unparse(value) for key, value in zip(fingerprint.args[0].keys, fingerprint.args[0].values)
                if isinstance(key, ast.Constant)}
    if (bindings.get("arguments"), bindings.get("dlp_version"), bindings.get("dlp_counts")) != (
            "safe_arguments", "dlp_policy.version", "inspection.counts"):
        raise ValueError("The action fingerprint must bind redacted arguments, the DLP version, and match counts")
    order = [
        check_call(modules, core_path, "authorize", "policy_from_session", None),
        check_call(modules, core_path, "authorize", "inspect_dlp", None),
        check_call(modules, core_path, "authorize", "action_for", None),
        fingerprint.lineno,
        statement_line(authorizer, "AVAILABLE_BOUND_APPROVAL"),
        statement_line(authorizer, "CHARGE_ACTIVE_SESSION"),
        statement_line(authorizer, "CONSUME_APPROVAL"),
    ]
    if order != sorted(order):
        raise ValueError("DLP must precede action binding, budget charges, and consumption of approvals")

    writer_path = "app/dlp_policy.py"
    writer = next(node for node in ast.walk(modules[writer_path])
                  if isinstance(node, ast.FunctionDef) and node.name == "replace_policy")
    writer_capability = find_call(modules[writer_path], "replace_policy", "require_capability", None)
    if (writer_capability is None or len(writer_capability.args) != 3
            or not isinstance(writer_capability.args[2], ast.Constant) or writer_capability.args[2].value != "manage"):
        raise ValueError("Publishing a DLP policy requires owner authority")
    policy_write_order = [
        check_call(modules, writer_path, "replace_policy", "core.db.write_store", None),
        check_call(modules, writer_path, "replace_policy", "require_capability", None),
        check_call(modules, writer_path, "replace_policy", "current_policy", None),
        statement_line(writer, "INSERT_DLP_POLICY"),
        check_call(modules, writer_path, "replace_policy", "core.events.append", None),
    ]
    if policy_write_order != sorted(policy_write_order):
        raise ValueError("DLP policy updates must remain authorized and audited in the write transaction")

    event_path = "app/events.py"
    collector = next(node for node in ast.walk(modules[event_path])
                     if isinstance(node, ast.FunctionDef) and node.name == "append")
    scans = [call.lineno for call in ast.walk(collector) if isinstance(call, ast.Call)
             and ast.unparse(call.func) == "inspect"]
    if (not scans or max(scans) >= statement_line(collector, "INSERT_EVENT")
            or statement_line(collector, "INSERT_EVENT") >= check_call(
                modules, event_path, "append", "append_integrity", None)):
        raise ValueError("Event redaction must precede storage and calculation of the canonical audit hash")

    llm_path = "app/gateways/llm.py"
    llm = next(node for node in ast.walk(modules[llm_path]) if isinstance(node, ast.FunctionDef) and node.name == "complete")
    dispatch = check_call(modules, llm_path, "complete", "bounded_upstream", None)
    leased_scans = [call.lineno for call in ast.walk(llm) if isinstance(call, ast.Call)
                    and ast.unparse(call.func) == "inspect_dlp"
                    and any(keyword.arg == "extra_secrets" for keyword in call.keywords)]
    if len(leased_scans) < 2 or not min(leased_scans) < dispatch < max(leased_scans):
        raise ValueError("Lease-aware DLP must guard provider input and output")
    print("DLP policy versions bind approved actions, and redaction precedes the canonical audit hash")


def check_provenance_boundaries(modules):
    registrations = migration_registrations(modules)
    if len(registrations) < 7 or (ast.literal_eval(registrations[6].elts[0]),
                                 ast.unparse(registrations[6].elts[2])) != ("0007", "v0007.apply"):
        raise ValueError("Provenance must follow the versioned DLP migration")

    core_path = "app/core.py"
    authorizer = next(node for node in ast.walk(modules[core_path])
                      if isinstance(node, ast.FunctionDef) and node.name == "authorize")
    ordered = [
        check_call(modules, core_path, "authorize", "self.db.write_store", None),
        check_call(modules, core_path, "authorize", "session_mask", None),
        check_call(modules, core_path, "authorize", "request_evidence", None),
        check_call(modules, core_path, "authorize", "fingerprint", None),
        check_call(modules, core_path, "authorize", "policy_restriction", None),
        statement_line(authorizer, "AVAILABLE_BOUND_APPROVAL"),
        statement_line(authorizer, "CHARGE_ACTIVE_SESSION"),
        statement_line(authorizer, "CONSUME_APPROVAL"),
        statement_line(authorizer, "ALLOW_DECISION"),
    ]
    if ordered != sorted(ordered):
        raise ValueError("Server-derived taint must be evaluated before the live approval, charge and claim")
    bound = find_call(modules[core_path], "authorize", "fingerprint", None)
    if not any(isinstance(node, ast.Dict) and any(
        isinstance(key, ast.Constant) and key.value == "taint_mask" and ast.unparse(value) == "bound_taint"
        for key, value in zip(node.keys, node.values)
    ) for node in ast.walk(bound)):
        raise ValueError("Nonempty taint must be bound to the action fingerprint")

    for name in ("_decision_event", "finish", "ingest"):
        audit = check_call(modules, core_path, name, "self.events.append", None)
        provenance = check_call(modules, core_path, name, "store_evidence", None)
        if audit >= provenance:
            raise ValueError("Provenance must reference an audit event committed in the same transaction")
    if find_call(modules[core_path], "observe", "store_evidence", None) is not None:
        raise ValueError("Agent observation metadata cannot mutate authoritative provenance")
    ingest = find_call(modules[core_path], "ingest", "evidence", None)
    if ingest is None or ast.unparse(ingest.args[0]) != "Source.SDK_INPUT":
        raise ValueError("SDK ingestion must use the server's own source label")
    check_call(modules, core_path, "approve", "session_mask", None)
    for name in ("authorize", "approve", "_claimed_row"):
        check_call(modules, core_path, name, "taint_context_changed", None)
    check_call(modules, core_path, "_claimed_row", "policy_restriction", None)
    check_call(modules, "app/shadow.py", "_candidate_result", "policy_restriction", None)

    for path, function, dispatch in (("app/gateways/llm.py", "complete", "bounded_upstream"),
                                     ("app/gateways/tools.py", "_call_catalogue", "lookup")):
        if check_call(modules, path, function, "self.core.claim_active", None) >= check_call(modules, path, function, dispatch, None):
            raise ValueError("Outbound dispatch must recheck the current taint-aware claim")

    catalog = next(node for node in modules["app/storage/statements.py"].body
                   if isinstance(node, ast.ClassDef) and node.name == "Statement")
    sql = {node.targets[0].id: node.value.value for node in catalog.body
           if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name) and isinstance(node.value, ast.Constant)}
    if "SET flags=flags | ?2" not in sql["MERGE_TAINT"] or "DO NOTHING" not in sql["ENSURE_TAINT_SCOPE"]:
        raise ValueError("Taint state must accumulate and existing conversation scopes must survive rollover")
    if "(d.taint_mask & d.taint_relevance)=(t.flags & d.taint_relevance)" not in sql["PENDING_APPROVAL_QUEUE"]:
        raise ValueError("The review queue must skip snapshots with changed relevant taint")
    print("Provenance is server-attributed and audit-linked, and effective and shadow policies share the taint evaluator")


def check_sequence_boundaries(modules):
    registrations = migration_registrations(modules)
    if len(registrations) < 8 or (ast.literal_eval(registrations[7].elts[0]),
                                 ast.unparse(registrations[7].elts[2])) != ("0008", "v0008.apply"):
        raise ValueError("Sequence history must follow the versioned provenance migration")

    core_path = "app/core.py"
    core = modules[core_path]
    authorizer = next(node for node in ast.walk(core)
                      if isinstance(node, ast.FunctionDef) and node.name == "authorize")
    transaction = next((node for node in authorizer.body if isinstance(node, ast.With)
                        and ast.unparse(node.items[0].context_expr) == "self.db.write_store()"), None)
    evaluation = find_call(core, "authorize", "history.evaluate", None)
    binding = find_call(core, "authorize", "binding_matches", None)
    if transaction is None or evaluation is None or binding is None or not {evaluation, binding} <= set(ast.walk(transaction)):
        raise ValueError("Sequence evaluation and binding must run inside the claim transaction")
    if not evaluation.lineno < binding.lineno < min(statement_line(authorizer, statement) for statement in (
            "AVAILABLE_BOUND_APPROVAL", "CHARGE_ACTIVE_SESSION", "CONSUME_APPROVAL", "ALLOW_DECISION")):
        raise ValueError("Sequence must restrict actions before approvals, budget charges and claims")

    check_call(modules, core_path, "approve", "binding_matches", None)
    check_call(modules, "app/shadow.py", "_candidate_result", "history.evaluate", None)
    for function, classifier in (("_decision_event", "decision_steps"), ("finish", "outcome_steps")):
        append = find_call(core, function, "self.events.append", None)
        if append is None or not any(keyword.arg == "sequence_steps" and isinstance(keyword.value, ast.Call)
                                     and ast.unparse(keyword.value.func) == f"self.events.{classifier}" for keyword in append.keywords):
            raise ValueError("Only authoritative decision and outcome classifiers may project gateway history")
    events = modules["app/events.py"]
    append = next(node for node in ast.walk(events) if isinstance(node, ast.FunctionDef) and node.name == "append")
    if statement_line(append, "INSERT_SEQUENCE_EVENT") >= check_call(modules, "app/events.py", "append", "append_integrity", None):
        raise ValueError("Sequence history must be projected on the event committed by the journal")

    history = modules["app/sequence_policy.py"]
    read = find_call(history, "evaluate", "self._repository.run", None)
    if read is None or ast.unparse(read.args[0]) != "Statement.SEQUENCE_HISTORY" or ast.unparse(read.args[1].elts[-1]) != "MAX_HISTORY_EVENTS + 1":
        raise ValueError("Sequence history must use the bounded tenant repository lookup")
    print("Sequence history is bounded, audit-linked and checked before live claims and approval consumption")


def check_parameter_policy_boundaries(modules):
    registrations = migration_registrations(modules)
    if len(registrations) < 9 or (ast.literal_eval(registrations[8].elts[0]),
        ast.unparse(registrations[8].elts[2])) != ("0009", "v0009.apply"):
        raise ValueError("Immutable policies and rate counters require migration 0009")
    migration = modules["app/storage/migrations/v0009.py"]
    sql = " ".join(node.value for node in ast.walk(migration)
                   if isinstance(node, ast.Constant) and isinstance(node.value, str))
    for guard in ("policy_version_no_update", "policy_version_no_delete", "policy_version_no_replace",
                  "policy_change_candidate_immutable", "DECISION_POLICY_VERSION_MISSING",
                  "PRIMARY KEY(tenant_id,agent_id,scope_key,tool_name)",
                  "FOREIGN KEY(tenant_id,agent_id,policy_version)"):
        if guard not in sql:
            raise ValueError(f"Missing policy storage safeguard: {guard}")

    core = modules["app/core.py"]
    authorize = next(node for node in ast.walk(core) if isinstance(node, ast.FunctionDef) and node.name == "authorize")
    transaction = next((node for node in authorize.body if isinstance(node, ast.With)
                        and ast.unparse(node.items[0].context_expr) == "self.db.write_store()"), None)
    calls = [find_call(core, "authorize", name, None)
             for name in ("normalize_action", "parameters.denial", "window.count", "window.consume")]
    audit = max((node.lineno for node in ast.walk(authorize) if isinstance(node, ast.Call)
                 and ast.unparse(node.func) == "self._decision_event"), default=0)
    if transaction is None or any(call is None for call in calls) or not set(calls) <= set(ast.walk(transaction)):
        raise ValueError("Parameter validation and counters must use the existing claim transaction")
    normalized, parameters, read, consume = (call.lineno for call in calls)
    if not (normalized < parameters < read < statement_line(authorize, "CHARGE_ACTIVE_SESSION")
            < statement_line(authorize, "CONSUME_APPROVAL") < consume
            < statement_line(authorize, "ALLOW_DECISION") < audit):
        raise ValueError("Rate checking, charging, consumption, claim and audit must be ordered")
    claim_gate = next((node for node in ast.walk(authorize) if isinstance(node, ast.If)
                       and ast.unparse(node.test) == "claim and limit is not None"), None)
    if claim_gate is None or calls[3] not in set(ast.walk(claim_gate)):
        raise ValueError("Only an actual tool claim may consume rate quota")
    check_call(modules, "app/shadow.py", "_candidate_result", "window.historical_count", None)
    if find_call(modules["app/shadow.py"], "_candidate_result", "window.consume", None) is not None:
        raise ValueError("Shadow policy must never consume rate quota")

    for name in ("register", "set_policy"):
        function = next(node for node in ast.walk(core) if isinstance(node, ast.FunctionDef) and node.name == name)
        gate = find_call(core, name, "SocError", "REVIEWED_POLICY_REQUIRED")
        if gate is None or gate.lineno >= statement_line(function, "INSERT_POLICY") or not any(
            isinstance(node, ast.If) and "self.settings.production" in ast.unparse(node.test)
            and gate in set(ast.walk(node)) for node in ast.walk(function)
        ):
            raise ValueError("Production policy registration and replacement must require independent review")
    check_call(modules, "app/governance.py", "review_draft", "independent_reviewer", None)
    check_call(modules, "app/governance.py", "independent_reviewer", "SocError", "INDEPENDENT_REVIEW_REQUIRED")
    check_call(modules, "app/governance.py", "activate_draft", "verify_review_actors", None)
    check_call(modules, "app/governance.py", "activate_draft", "_base", None)
    check_call(modules, "app/main.py", "soc_error", "asyncio.to_thread", None)
    check_call(modules, "app/main.py", "audit_direct_rejection", "core.events.append", None)
    check_call(modules, "app/policy_files.py", "preview_policy", "core.db.read_store", None)
    check_call(modules, "app/policy_files.py", "preview_policy", "repository.begin_snapshot", None)
    check_call(modules, "app/policy_files.py", "_replay_arguments", "inspect_for_core", None)
    check_call(modules, "app/policy_files.py", "_replay_arguments", "hmac.compare_digest", None)
    for node in ast.walk(modules["app/policy_files.py"]):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in {"write_store", "consume", "append_integrity"}:
                raise ValueError("Policy preview may not mutate policy state, quotas or audit")
    registry = modules["app/storage/sensitive_columns.py"]
    columns = next(node.value for node in registry.body if isinstance(node, ast.Assign)
                   and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "SENSITIVE_COLUMNS_V0011")
    registered = {key.value: set(ast.literal_eval(value.args[0])) for key, value in zip(columns.keys, columns.values)}
    for table, names in {"decisions": {"rate_scope"}, "policy_changes": {"author_subject", "reviewer_subject"},
                         "tool_rate_counters": {"scope_key"}}.items():
        if not names <= registered.get(table, set()):
            raise ValueError(f"Sensitive policy or rate fields missing from registry: {table}")
    print("Parameter policies use immutable versions, reviewed production writes and atomic tool quotas")


def check_mcp_boundaries(modules):
    registrations = migration_registrations(modules)
    if len(registrations) < 10 or (ast.literal_eval(registrations[9].elts[0]),
        ast.unparse(registrations[9].elts[2])) != ("0010", "v0010.apply"):
        raise ValueError("MCP registry requires migration 0010")
    migration = modules["app/storage/migrations/v0010.py"]
    sql = " ".join(node.value for node in ast.walk(migration)
                   if isinstance(node, ast.Constant) and isinstance(node.value, str))
    for guard in ("PRIMARY KEY(tenant_id,server_id)", "PRIMARY KEY(tenant_id,alias,version)",
                  "FOREIGN KEY(tenant_id,alias,version,descriptor_digest)", "MCP_RECORD_IMMUTABLE",
                  "mcp_pin_candidate_immutable"):
        if guard not in sql:
            raise ValueError(f"Missing MCP storage safeguard: {guard}")

    core = modules["app/core.py"]
    authorize = next(node for node in ast.walk(core) if isinstance(node, ast.FunctionDef) and node.name == "authorize")
    transaction = next((node for node in authorize.body if isinstance(node, ast.With)
                        and ast.unparse(node.items[0].context_expr) == "self.db.write_store()"), None)
    gate = find_call(core, "authorize", "self._mcp_gate", None)
    if transaction is None or gate is None or gate not in set(ast.walk(transaction)):
        raise ValueError("MCP proof must be rechecked in the claim transaction")
    if gate.lineno >= statement_line(authorize, "CHARGE_ACTIVE_SESSION"):
        raise ValueError("MCP proof must be checked before charging budget or consuming approvals")
    verify_pin = find_call(core, "_mcp_gate", "observation.matches", None)
    quarantine = find_call(core, "_mcp_gate", "quarantine_tool", None)
    if verify_pin is None or quarantine is None or verify_pin.lineno >= quarantine.lineno:
        raise ValueError("Stale MCP proof may not quarantine a replacement pin")
    create = next(node for node in ast.walk(core) if isinstance(node, ast.FunctionDef) and node.name == "_create_decision")
    if statement_line(create, "INSERT_DECISION") >= statement_line(create, "MCP_BIND_DECISION"):
        raise ValueError("MCP evidence must bind to a durable decision")
    for name in ("authorize", "approve", "_claimed_row"):
        function = next(node for node in ast.walk(core) if isinstance(node, ast.FunctionDef) and node.name == name)
        statement_line(function, "MCP_ACTIVE_DECISION_PIN")

    gateway = "app/gateways/tools.py"
    order = [check_call(modules, gateway, "_call_mcp", call, None) for call in (
        "self._probe_mcp", "self.core.authorize", "self.core.claim_active", "connection.invoke", "self.core.finish",
    )]
    if order != sorted(order):
        raise ValueError("MCP invocation must follow live proof and a committed current claim")
    check_call(modules, gateway, "_call_mcp", "evidence", None)
    check_call(modules, gateway, "discover", "quarantine_tool", None)
    admission = check_call(modules, "app/gateways/mcp_upstream.py", "discover", "configured_endpoint", None)
    inventory = check_call(modules, "app/gateways/mcp_upstream.py", "discover", "connection.read_inventory", None)
    if admission >= inventory:
        raise ValueError("MCP endpoint admission must precede the protocol handshake")
    check_call(modules, "app/gateways/mcp_upstream.py", "read_inventory", "MCPFailure", "MCP_SERVER_IDENTITY_MISMATCH")
    check_call(modules, "app/gateways/mcp_upstream.py", "_post", "_decode_frame", None)
    check_call(modules, "app/gateways/mcp_upstream.py", "_decode_frame", "json.loads", None)
    check_call(modules, "app/gateways/mcp_upstream.py", "verify", "hmac.compare_digest", None)
    check_call(modules, "app/mcp_registry.py", "quarantine_tool", "invalidate_unclaimed", None)
    check_call(modules, "app/mcp_registry.py", "quarantine_tool", "core.events.append", None)
    check_call(modules, "app/governance.py", "review_mcp_pin", "independent_reviewer", None)
    for call in ("has_independent_review", "verify_review_actors", "_verify_mcp_change", "invalidate_unclaimed"):
        check_call(modules, "app/governance.py", "publish_mcp_pin", call, None)
    print("MCP tools require bounded live proof, durable pinned claims, quarantine and independently reviewed activation")


def check_encryption_at_rest(root, modules):
    registrations = migration_registrations(modules)
    migration = registrations[10].elts if len(registrations) >= 11 else ()
    if not migration or (ast.literal_eval(migration[0]), ast.unparse(migration[2])) != ("0011", "v0011.apply"):
        raise ValueError("Encryption must run in migration 0011 after the MCP registry")
    apply_path = "app/storage/migrations/v0011.py"
    for call in ("encrypt_existing_fields", "register_ciphertext_guards", "register_live_views"):
        check_call(modules, apply_path, "apply", call, None)
    storage = "app/storage/sqlite.py"
    check_call(modules, storage, "cleanup_backfill", "connection.execute", "PRAGMA wal_checkpoint(TRUNCATE)")
    check_call(modules, storage, "rotate_keys", "rewrite_fields", None)
    check_call(modules, "app/crypto.py", "seal", "os.urandom", None)
    check_call(modules, "app/crypto.py", "open", "self._cipher.decrypt", None)
    probe = subprocess.run([sys.executable, "-m", "pytest", "-q",
                            "tests/test_encryption_at_rest.py::test_all_registered_fields_are_ciphertext",
                            "tests/test_delegated_identity.py::test_migration_0012_encrypts_new_fields_and_restores_wal",
                            "tests/test_memory_lifecycle.py::test_migration_0013_encrypts_new_provenance_and_restores_wal",
                            "tests/test_circuit_breakers.py::test_migration_0014_encrypted_wal_restore_and_key_rotation",
                            "tests/test_agent_inventory.py::test_migration_0015_inventory_ciphertext_wal_restore_and_rotation"],
                           cwd=root, timeout=90, check=False)
    if probe.returncode != 0:
        raise ValueError("Raw SQLite encryption coverage failed for the sensitive column registry")
    print("Every registered sensitive column stores a versioned envelope on live writes and legacy backfill")


def check_delegated_identity(modules):
    migrations = migration_registrations(modules)
    if len(migrations) < 12 or (ast.literal_eval(migrations[11].elts[0]),
                                ast.unparse(migrations[11].elts[2])) != ("0012", "v0012.apply"):
        raise ValueError("On-behalf-of identity requires migration 0012")
    core_path = "app/core.py"
    claim = modules[core_path]
    authorizer = next(node for node in ast.walk(claim) if isinstance(node, ast.FunctionDef) and node.name == "authorize")
    tx = next((node for node in authorizer.body if isinstance(node, ast.With)
               and ast.unparse(node.items[0].context_expr) == "self.db.write_store()"), None)
    check = find_call(claim, "authorize", "execution_authority", None)
    if tx is None or check is None or check not in set(ast.walk(tx)) or check.lineno >= statement_line(authorizer, "CHARGE_ACTIVE_SESSION"):
        raise ValueError("Delegated authority must restrict the atomic claim before any budget charge")
    check_call(modules, core_path, "create_session", "prepare_delegation", None)
    check_call(modules, core_path, "revoke_session_delegation", "require_capability", None)
    for method in ("approve", "_claimed_row", "read_outcome"):
        check_call(modules, core_path, method, "self._decision_delegation", None)
    gate = "app/gateways/tools.py"
    check_call(modules, gate, "_call_catalogue", "self.core.claim_active", None)
    check_call(modules, "app/credential_broker.py", "resolve", "delegation.permits", None)
    check_call(modules, "app/gateways/catalogue.py", "lookup", "credential.require", None)
    check_call(modules, "app/shadow.py", "_candidate_result", "execution_authority", None)
    check_call(modules, "app/delegation.py", "intersect_scopes", "frozenset(agent_scopes).intersection", None)
    print("Delegation uses issuer grants and exact intersected resource authority at claim, approval and dispatch")


def check_memory_boundaries(modules):
    migrations = migration_registrations(modules)
    if len(migrations) < 13 or (ast.literal_eval(migrations[12].elts[0]),
                                ast.unparse(migrations[12].elts[2])) != ("0013", "v0013.apply"):
        raise ValueError("Memory lifecycle requires migration 0013")
    check_call(modules, "app/storage/migrations/v0013.py", "apply", "register_ciphertext_guards", None)
    gate = "app/gateways/memory.py"
    ordered = [check_call(modules, gate, "access", call, None) for call in (
        "self.core.authorize", "self.core.db.write_store", "self.core._claimed_row",
        "MemoryAddress.for_claim", "self.core.finish",
    )]
    if ordered != sorted(ordered):
        raise ValueError("Memory access must revalidate a committed claim before deriving the namespace and recording its outcome")
    for operation in ("_read", "_write"):
        check_call(modules, gate, operation, "record_memory_signal", None)
    read_evidence = find_call(modules[gate], "_read", "evidence", None)
    if read_evidence is None or ast.unparse(read_evidence.args[0]) != "Source.MEMORY_READ":
        raise ValueError("Released memory must use the server's memory-read taint source")
    for method in ("authorize", "_claimed_row", "read_outcome"):
        check_call(modules, "app/core.py", method, "memory_lease_matches", None)
    check_call(modules, gate, "_write", "write_attribution", None)
    check_call(modules, "app/memory_provenance.py", "memory_lease_matches", "hmac.compare_digest", None)
    catalog = next(node for node in modules["app/storage/statements.py"].body
                   if isinstance(node, ast.ClassDef) and node.name == "Statement")
    sql = {node.targets[0].id: ast.literal_eval(node.value) for node in catalog.body if isinstance(node, ast.Assign)}
    for name in ("PUT_MEMORY", "LIVE_MEMORY", "DELETE_CURRENT_MEMORY"):
        for required in ("tenant_id=?1", "agent_id=?2", "session_id=?3", "'memory_entries','namespace',?4",
                         "'memory_entries','item_key',?5", "updated_at+"):
            if required not in sql[name]:
                raise ValueError(f"{name} must enforce the tenant, lease, namespace, key and TTL")
    if "provenance_id=?11" not in sql["PUT_MEMORY"] or "provenance_id=?7" not in sql["DELETE_CURRENT_MEMORY"]:
        raise ValueError("Memory refresh and delete must use revision checks")
    print("Memory access uses a committed lease-bound claim, indexed expiry, revision checks and audit-linked taint")


def check_circuit_breakers(modules):
    migrations = migration_registrations(modules)
    if len(migrations) < 14 or (ast.literal_eval(migrations[13].elts[0]),
                                ast.unparse(migrations[13].elts[2])) != ("0014", "v0014.apply"):
        raise ValueError("Circuit breakers require migration 0014")
    check_call(modules, "app/storage/migrations/v0014.py", "apply", "register_ciphertext_guards", None)
    core = "app/core.py"
    claim = next(node for node in ast.walk(modules[core]) if isinstance(node, ast.FunctionDef) and node.name == "authorize")
    evaluate = check_call(modules, core, "authorize", "breaker_window.evaluate", None)
    if evaluate >= statement_line(claim, "CHARGE_ACTIVE_SESSION"):
        raise ValueError("Circuit thresholds must run before budget charge and approval consumption")
    for stage in ("authorize", "_claimed_row", "read_outcome"):
        check_call(modules, core, stage, "containment_reason", None)
    check_call(modules, core, "_decision_event", "apply_circuit_containment", None)
    check_call(modules, "app/response.py", "apply_circuit_containment", "core.events.append", None)
    check_call(modules, "app/response.py", "_release_breaker", "require_capability", None)
    check_call(modules, "app/response.py", "_release_breaker", "_operator_justification", None)
    check_call(modules, "app/shadow.py", "record_evaluation", "breaker_window.evaluate_candidate", None)
    print("Circuit-breaker policy checks precede the claim and containment has transaction-bound evidence and release")


def check_agent_inventory(modules):
    migrations = migration_registrations(modules)
    if len(migrations) < 15 or (ast.literal_eval(migrations[14].elts[0]),
                                ast.unparse(migrations[14].elts[2])) != ("0015", "v0015.apply"):
        raise ValueError("Agent inventory requires migration 0015")
    for call in ("register_live_views", "register_ciphertext_guards"):
        check_call(modules, "app/storage/migrations/v0015.py", "apply", call, None)
    core = "app/core.py"
    claim = next(node for node in ast.walk(modules[core]) if isinstance(node, ast.FunctionDef) and node.name == "authorize")
    tx = next((node for node in claim.body if isinstance(node, ast.With)
               and ast.unparse(node.items[0].context_expr) == "self.db.write_store()"), None)
    profile = find_call(modules[core], "authorize", "self._session_inventory", None)
    approval = check_call(modules, core, "authorize", "tier_review_required", None)
    if tx is None or profile is None or profile not in set(ast.walk(tx)) or approval >= statement_line(claim, "CHARGE_ACTIVE_SESSION"):
        raise ValueError("Inventory risk and tier review must gate the atomic claim before budget or approval consumption")
    for stage in ("_claimed_row", "read_outcome", "mcp_tools_for_lease", "approve"):
        check_call(modules, core, stage, "self._session_inventory", None)
    check_call(modules, core, "create_session", "inventory.context_for", None)
    authorization = find_call(modules["app/inventory.py"], "update_inventory", "require_capability", None)
    if authorization is None or ast.literal_eval(authorization.args[2]) != "manage":
        raise ValueError("Agent inventory mutations require an authorized owner")
    check_call(modules, "app/governance.py", "activate_draft", "link_policy", None)
    check_call(modules, "app/shadow.py", "record_evaluation", "_candidate_tier", None)
    print("Inventory links reviewed policy versions and checks tenant-scoped posture before lease, claim, and dispatch")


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
        check_shadow_evidence(modules["app/shadow.py"])
        check_broker_boundary(modules)
        check_offline_evaluation(root, modules)
        check_versioned_audit(root, modules)
        check_dlp_boundaries(modules)
        check_provenance_boundaries(modules)
        check_sequence_boundaries(modules)
        check_parameter_policy_boundaries(modules)
        check_mcp_boundaries(modules)
        check_delegated_identity(modules)
        check_memory_boundaries(modules)
        check_circuit_breakers(modules)
        check_agent_inventory(modules)
        check_encryption_at_rest(root, modules)
    except (ValueError, subprocess.TimeoutExpired) as exc:
        print(exc)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
