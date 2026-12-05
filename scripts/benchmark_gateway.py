"""Measure durable gateway overhead with a mock upstream and fresh WAL databases."""
import argparse
from contextlib import ExitStack
import hmac
from importlib.metadata import version
import json
import math
import os
from pathlib import Path
import platform
import secrets
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns, time
from types import SimpleNamespace
from unittest.mock import patch


WARMUP = 30
SAMPLES = 200
RUNS = 2
RELATIVE_LIMIT_PCT = 30
SAFETY_CEILING_MS = 126.408
STRICT_LIMIT_MS = 65.0
MODEL = "configured-fixture-model"
UPSTREAM_URL = "https://example.invalid/v1/chat/completions"
CATALOGUE_URL = "https://catalogue.invalid/v1/item"
CATALOGUE_TOOL = "store_catalog_lookup"
MCP_URL = "https://mcp.invalid/mcp"
MCP_TOOL = "mcp.catalog.lookup"
MCP_DESCRIPTOR = {"name": "lookup", "description": "Read the synthetic catalogue.",
    "input_schema": {"type": "object", "properties": {"sku": {"type": "string", "maxLength": 80}},
                     "required": ["sku"], "additionalProperties": False}}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def percentiles(samples):
    ordered = sorted(samples)
    return {f"p{p}_ms": round(ordered[math.ceil(p * len(ordered) / 100) - 1] / 1e6, 3)
            for p in (50, 95, 99)}


def install_mcp_pin(client, admin):
    reviewer = client.post("/admin/operators", headers=admin,
                           json={"label": "Benchmark-Reviewer", "role": "analyst"}).raise_for_status().json()
    draft = client.post("/admin/mcp/pin-changes", headers=admin, json={
        "server_id": "catalog", "server_name": "mock-catalogue", "server_version": "1.0",
        "descriptor": MCP_DESCRIPTOR, "expected_version": 0, "justification": "Review offline MCP benchmark fixture",
    }).raise_for_status().json()
    path = "/admin/mcp/pin-changes/" + draft["change_id"]
    binding = {"candidate_digest": draft["candidate_digest"]}
    client.post(path + "/review", headers={"Authorization": "Bearer " + reviewer["operator_token"]},
                json={**binding, "verdict": "approve"}).raise_for_status()
    client.post(path + "/publish", headers=admin, json=binding).raise_for_status()
    return draft["descriptor_digest"]


def provision(client, admin, *, shadow, sequence, sequence_history_rows, parameters, mcp,
              memory=False, breakers=False, inventory=False):
    rules = [
        {"kind": "tool", "name": "catalog_lookup", "targets": ["SKU-100"], "tasks": ["sales"], "cost_units": 1},
        {"kind": "tool", "name": "discount_apply", "targets": ["SKU-100"], "tasks": ["sales"], "cost_units": 3,
         "require_approval": True},
        {"kind": "llm", "name": "chat_completions", "targets": [MODEL], "tasks": ["sales"], "cost_units": 1},
        {"kind": "memory", "name": "memory_read", "targets": ["demo_memory"], "tasks": ["sales"]},
        {"kind": "memory", "name": "memory_write", "targets": ["demo_memory"], "tasks": ["sales"]},
    ]
    if sequence is not None:
        rules[2]["sequence_policy"] = sequence
    if parameters:
        parameter_policy = {"argument_schema": {
            "type": "object", "required": ["sku"], "additionalProperties": False,
            "properties": {"sku": {"type": "string", "minLength": 7, "maxLength": 80, "enum": ["SKU-100"]}},
        }, "regex": {"sku": {"allow": [r"^SKU-\d{3}$"], "deny": ["999$"]}},
            "destination": {"hosts": ["catalogue.invalid"]},
            "rate_limit": {"max_calls": 1000, "window_seconds": 86400}}
        rules.append({"kind": "tool", "name": CATALOGUE_TOOL, "targets": ["SKU-100"], "tasks": ["sales"],
                      "parameter_policy": parameter_policy})
    if mcp:
        rules.append({"kind": "tool", "name": MCP_TOOL, "targets": ["catalog"], "tasks": ["sales"]})
    if memory:
        for rule in rules:
            if rule["kind"] == "memory":
                rule["delegated_scopes"] = [rule["name"].replace("memory_", "memory.")]
    breaker_rules = [
        {"id": "loop-window", "detector": "loop", "scope": "session", "action": "throttle",
         "window_seconds": 300, "threshold": 512, "cooldown_seconds": 60},
        {"id": "spend-window", "detector": "cost_velocity", "scope": "agent", "action": "freeze",
         "window_seconds": 300, "threshold": 200_000},
    ] if breakers else []
    risk_controls = {"minimum_tier": "critical", "budget_ceiling": 200_000} if inventory else None
    response = client.post("/admin/agents", headers=admin, json={
        "name": "Fixture sales agent", "framework": "python",
        "integrations": ["mcp_stdio", "llm_proxy", "runtime_sdk"],
        "policy": {"rules": rules, **({"circuit_breakers": breaker_rules} if breakers else {}),
                   **({"risk_controls": risk_controls} if inventory else {})},
        **({"inventory": {"owner_ref": "benchmark-owner", "data_sensitivity": "restricted"}} if inventory else {}),
    })
    require(response.status_code == 201, f"Agent setup returned HTTP {response.status_code}")
    agent = response.json()
    if shadow:
        agent_path = f"/admin/agents/{agent['agent_id']}"
        candidate_rules = [rule for rule in rules if rule["kind"] != "llm" and rule["name"] != MCP_TOOL]
        if memory:
            candidate_rules = [rule for rule in candidate_rules if rule["name"] != "memory_write"]
        if sequence is not None:
            predicates = [*sequence["predicates"][:-1], {"predicate": "count", "steps": ["claimed"],
                "window_seconds": sequence["predicates"][0]["window_seconds"], "at_least": sequence_history_rows,
                "effect": "deny"}]
            candidate_rules.append({**rules[2], "sequence_policy": {"predicates": predicates}})
        if parameters:
            candidate_rules[-1] = {**rules[-1], "parameter_policy": {
                **parameter_policy, "rate_limit": {"max_calls": 1, "window_seconds": 86400},
            }}
        if breakers or inventory:
            candidate_rules = rules
        draft = client.post(f"{agent_path}/policy-drafts", headers=admin, json={
            "expected_version": 1, "policy": {"rules": candidate_rules,
                **({"circuit_breakers": [{**breaker_rules[1], "threshold": 1}]} if breakers else {}),
                **({"risk_controls": {**risk_controls, "review_from": "high"}} if inventory else {})},
        })
        require(draft.status_code == 201, f"Shadow draft returned HTTP {draft.status_code}")
        change = draft.json()
        selected = client.put(f"{agent_path}/shadow", headers=admin, json={
            "change_id": change["change_id"], "candidate_digest": change["candidate_digest"],
        })
        require(selected.status_code == 200, f"Shadow selection returned HTTP {selected.status_code}")
    session = {
        "agent_id": agent["agent_id"], "approved_task": "sales", "budget_limit": 200_000,
    }
    if memory:
        session["delegation"] = {"end_user_id": "fixture-memory-benchmark-user",
                                 "scopes": ["memory.read", "memory.write"], "expires_at": time() + 3600}
    response = client.post("/admin/sessions", headers=admin, json=session)
    require(response.status_code == 201, f"Session setup returned HTTP {response.status_code}")
    lease = response.json()
    headers = {"Authorization": f"Bearer {agent['agent_token']}", "X-SOC-Session": lease["session_id"]}
    if memory:
        headers["X-SOC-Memory-Lease"] = lease["memory_lease_token"]
    return headers


def measure(db_path, *, shadow, sequence, parameters, mcp, breakers=False, inventory=False):
    import httpx
    from fastapi.testclient import TestClient
    from app.config import Settings
    from app import core
    from app.gateways import llm, tools
    from app.main import create_app

    settings = Settings(db_path=db_path, admin_key=secrets.token_urlsafe(32),
                        upstream_url=UPSTREAM_URL, upstream_key=secrets.token_urlsafe(32),
                        upstream_model=MODEL, enable_external_llm=True,
                        catalogue_url=CATALOGUE_URL if parameters else None,
                        catalogue_secret_ref="env:SOC_BENCH_CATALOGUE_KEY" if parameters else None,
                        **({"mcp_endpoints": {"catalog": MCP_URL}} if mcp else {}))
    admin = {"Authorization": f"Bearer {settings.admin_key}"}
    body = {"model": MODEL, "messages": [{"role": "user", "content": "lookup SKU-100"}], "max_tokens": 32}
    provider_times, totals, overheads = [], [], []
    decision_ids = set()

    def mock_upstream(request):
        start = perf_counter_ns()
        require(str(request.url) == UPSTREAM_URL, "Unexpected mock provider URL")
        require(hmac.compare_digest(request.headers["Authorization"], f"Bearer {settings.upstream_key}"),
                "Unexpected mock provider authorization")
        require(json.loads(request.content)["model"] == MODEL, "Unexpected mock model")
        response = httpx.Response(200, json={
            "id": "mock-completion", "model": MODEL,
            "choices": [{"index": 0, "message": {"role": "assistant", "content": "Catalogue fixture."},
                         "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 12, "completion_tokens": 7, "total_tokens": 19},
        })
        provider_times.append(perf_counter_ns() - start)
        return response

    def mock_catalogue(url, sku, credential, *, timeout):
        start = perf_counter_ns()
        credential.require(scope="catalogue.read", audience=url)
        require(url == CATALOGUE_URL and sku == "SKU-100", "Unexpected catalogue destination or SKU")
        response = {"sku": sku, "title": "Fixture studio light", "price_cents": 4000}
        provider_times.append(perf_counter_ns() - start)
        return response

    mcp_methods = []

    def mock_mcp(request):
        from app.gateways.mcp_upstream import PROTOCOL_VERSION

        start = perf_counter_ns()
        require(str(request.url) == MCP_URL and request.method == "POST", "Unexpected mock MCP request")
        frame = json.loads(request.content)
        method = frame["method"]
        mcp_methods.append(method)
        if method == "initialize":
            result = {"protocolVersion": PROTOCOL_VERSION, "capabilities": {"tools": {}},
                      "serverInfo": {"name": "mock-catalogue", "version": "1.0"}}
        elif method == "notifications/initialized":
            return httpx.Response(202)
        elif method == "tools/list":
            result = {"tools": [{"name": MCP_DESCRIPTOR["name"], "description": MCP_DESCRIPTOR["description"],
                                 "inputSchema": MCP_DESCRIPTOR["input_schema"]}]}
        else:
            require(method == "tools/call" and frame["params"] == {"name": "lookup", "arguments": {"sku": "SKU-100"}},
                    "Unexpected mock tool execution")
            result = {"content": [{"type": "text", "text": "Fixture studio light"}]}
        response = httpx.Response(200, json={"jsonrpc": "2.0", "id": frame["id"], "result": result})
        if method == "tools/call":
            provider_times.append(perf_counter_ns() - start)
        return response

    def mock_client(*args, **kwargs):
        return httpx.Client(*args, **kwargs, transport=httpx.MockTransport(mock_upstream))

    provider_http = SimpleNamespace(Client=mock_client, RequestError=httpx.RequestError,
                                    TimeoutException=httpx.TimeoutException, HTTPStatusError=httpx.HTTPStatusError)
    app = create_app(settings, **({"mcp_transport": httpx.MockTransport(mock_mcp)} if mcp else {}))
    with ExitStack() as stack:
        stack.enter_context(patch.object(llm, "httpx", provider_http))
        if parameters:
            captured = time()
            lease = json.dumps({"token": secrets.token_urlsafe(32), "scope": "catalogue.read",
                                "audience": CATALOGUE_URL, "expires_at": captured + 900})
            stack.enter_context(patch.dict(os.environ, {"SOC_BENCH_CATALOGUE_KEY": lease}))
            stack.enter_context(patch.object(tools, "lookup", mock_catalogue))
            stack.enter_context(patch.object(core, "now", lambda: captured))
        client = stack.enter_context(TestClient(app))
        seed_count, sequence_rules = 0, None
        if sequence:
            from app import events, sequence_policy

            seed_count = sequence_policy.MAX_HISTORY_EVENTS
            window = sequence_policy.MAX_WINDOW_SECONDS
            seconds_per_call = window / seed_count
            first_sample = time() - (WARMUP + SAMPLES) * seconds_per_call
            clock = [first_sample]
            stack.enter_context(patch.object(events, "now", lambda: clock[0]))
            stack.enter_context(patch.object(sequence_policy, "now", lambda: clock[0]))
            predicates = [{"predicate": "ordered", "steps": [missing, "claimed", "claimed"],
                           "window_seconds": window, "effect": "deny"}
                          for missing in ("failed", "memory_read", "catalogue_read", "denied")]
            require(len(predicates) == sequence_policy.MAX_PREDICATES, "Expected the maximum number of sequence predicates")
            sequence_rules = {"predicates": predicates}

        pin_digest = install_mcp_pin(client, admin) if mcp else None
        headers = provision(client, admin, shadow=shadow, sequence=sequence_rules,
                            sequence_history_rows=seed_count, parameters=parameters, mcp=mcp,
                            breakers=breakers, inventory=inventory)
        tool_body = {"name": MCP_TOOL if mcp else CATALOGUE_TOOL, "arguments": {"sku": "SKU-100"}, "session_id": headers["X-SOC-Session"]}
        for index in range(-seed_count, WARMUP + SAMPLES):
            if sequence:
                # One old claim expires per new call. The full window and maximum
                # row count stay constant throughout the timed requests.
                clock[0] = first_sample + index * seconds_per_call
            headers["X-SOC-Request-ID"] = f"phase0-perf-{index:04d}"
            start = perf_counter_ns()
            if parameters or mcp:
                response = client.post("/v1/tools/call", headers=headers,
                                       json={**tool_body, "request_id": headers["X-SOC-Request-ID"]})
            else:
                response = client.post("/v1/chat/completions", headers=headers, json=body)
            elapsed = perf_counter_ns() - start
            require(response.status_code == 200, f"Gateway call {index} returned HTTP {response.status_code}")
            if parameters or mcp:
                result = response.json()
                require(result["outcome"]["status"] == "SUCCEEDED", "Tool workload was not dispatched")
                if mcp:
                    require(result["decision"]["mcp"]["descriptor_digest"] == pin_digest, "MCP decision pin differs")
                decision_id = result["decision"]["decision_id"]
            else:
                decision_id = response.headers.get("X-SOC-Decision-ID")
            require(decision_id and decision_id not in decision_ids, "Missing or duplicate decision ID")
            decision_ids.add(decision_id)
            require(len(provider_times) == seed_count + index + 1, "Expected exactly one mock execution per completion")
            if index >= WARMUP:
                totals.append(elapsed)
                overheads.append(elapsed - provider_times[-1])
        audit = client.get("/admin/audit/verify", headers=admin)
        require(audit.status_code == 200 and audit.json()["status"] == "verified", "Audit verification failed")
        if shadow:
            report = client.get("/admin/shadow/report?group_by=tool", headers=admin)
            require(report.status_code == 200, "Shadow report unavailable")
            (row,) = report.json()["rows"]
            candidate_allows = 1 if parameters else seed_count
            total = seed_count + WARMUP + SAMPLES
            if inventory:
                require(row["would_require_approval"] == total and row["effective_allow"] == total,
                        "Candidate tier review must leave live authorization unchanged")
            else:
                require(row["would_allow"] == candidate_allows and row["would_deny"] == total - candidate_allows
                        and row["effective_allow"] == total, "Unexpected Shadow report totals")
        with app.state.core.db.read() as connection:
            require(connection.execute("PRAGMA journal_mode").fetchone()[0] == "wal", "SQLite WAL unavailable")
            decisions, charge = connection.execute(
                "SELECT COUNT(*), SUM(cost_units) FROM decisions WHERE decision='ALLOW' AND state='succeeded'"
            ).fetchone()
            outcomes = connection.execute("SELECT COUNT(*) FROM outcomes WHERE status='SUCCEEDED'").fetchone()[0]
            charged = connection.execute("SELECT budget_used FROM sessions").fetchone()[0]
            require(decisions == outcomes == seed_count + WARMUP + SAMPLES, "Durable decisions and outcomes are incomplete")
            require(charged == charge and charged > 0, "Session charge does not balance")
            if parameters:
                (claims,) = connection.execute("SELECT SUM(claims) FROM tool_rate_counters").fetchone()
                require(claims == decisions, "Per-tool rate charges do not balance with claims")
            if mcp:
                bound = connection.execute("SELECT COUNT(*) FROM mcp_decision_pins WHERE descriptor_digest=?", (pin_digest,)).fetchone()[0]
                require(bound == decisions and mcp_methods == [
                    "initialize", "notifications/initialized", "tools/list", "tools/call",
                ] * decisions, "MCP benchmark did not reverify and bind every tool claim")
            if sequence:
                marks, first, last = connection.execute("SELECT COUNT(*),MIN(occurred_at),MAX(occurred_at) FROM events WHERE sequence_steps=1").fetchone()
                require(marks == decisions and last - first == (marks - 1) * seconds_per_call,
                        "Expected a uniformly spaced history of gateway claims")
    return {"samples": len(overheads), "warmup": WARMUP, "errors": 0,
            "overhead": percentiles(overheads), "end_to_end": percentiles(totals),
            "mock_callback": percentiles(provider_times[seed_count + WARMUP:]), "journal": "verified",
            "decisions_and_outcomes": decisions, "shadow_enabled": shadow,
            **({"parameter_policy": True, "rate_charges": claims} if parameters else {}),
            **({"mcp_registry": True, "pinned_claims": bound} if mcp else {}),
            **({"inventory_risk_controls": True} if inventory else {}),
            **({"sequence_window_seconds": window, "sequence_history_rows": seed_count,
                "sequence_predicates_per_policy": len(predicates)} if sequence else {})}


def measure_memory(db_path, *, shadow):
    from fastapi.testclient import TestClient
    from app.config import Settings
    from app.main import create_app

    settings = Settings(db_path=db_path, admin_key=secrets.token_urlsafe(32))
    admin = {"Authorization": f"Bearer {settings.admin_key}"}
    value = "A synthetic memory performance fixture. " * 32
    timings = {"write": [], "read": []}
    decisions = set()
    with TestClient(create_app(settings)) as client:
        headers = provision(client, admin, shadow=shadow, sequence=None, sequence_history_rows=0,
                            parameters=False, mcp=False, memory=True)
        base = {"session_id": headers["X-SOC-Session"], "key": "benchmark-note"}
        for index in range(WARMUP + SAMPLES):
            for operation in timings:
                request_id = f"memory-{operation}-{index:04d}"
                payload = {**base, "request_id": request_id}
                if operation == "write":
                    payload.update(value=value, ttl_seconds=3600)
                start = perf_counter_ns()
                response = client.post(f"/v1/memory/{operation}", headers=headers, json=payload)
                elapsed = perf_counter_ns() - start
                require(response.status_code == 200, f"Memory {operation} returned HTTP {response.status_code}")
                receipt = response.json()
                require(receipt["outcome"]["status"] == "SUCCEEDED", f"Memory {operation} failed")
                decision_id = receipt["decision"]["decision_id"]
                require(decision_id and decision_id not in decisions, "Missing or duplicate memory decision ID")
                decisions.add(decision_id)
                if operation == "write":
                    revision = receipt["result"]["revision"]
                else:
                    require(receipt["result"]["value"] == value and receipt["result"]["revision"] == revision,
                            "Memory content or revision differs")
                if index >= WARMUP:
                    timings[operation].append(elapsed)
        audit = client.get("/admin/audit/verify", headers=admin)
        require(audit.status_code == 200 and audit.json()["status"] == "verified", "Memory audit verification failed")
        if shadow:
            report = client.get("/admin/shadow/report?group_by=tool", headers=admin).raise_for_status().json()["rows"]
            require(sum(row["would_deny"] for row in report) == WARMUP + SAMPLES, "Unexpected memory Shadow denials")
            require(sum(row["effective_allow"] for row in report) == len(decisions), "Unexpected effective memory results")
    operations = {operation: percentiles(samples) for operation, samples in timings.items()}
    return {"samples": 2 * SAMPLES, "warmup": WARMUP, "errors": 0, "journal": "verified",
            "overhead": {field: max(values[field] for values in operations.values()) for field in operations["read"]},
            "operations": operations, "decisions_and_outcomes": len(decisions), "shadow_enabled": shadow}


def suite(repo, db_dir, revision, *, shadow=False, sequence=False, parameters=False, mcp=False,
          memory=False, breakers=False, inventory=False):
    if revision is None:
        revision = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
    # Choose the checked-out implementation before importing the app.
    sys.path.insert(0, str(repo))
    runs = []
    for _ in range(RUNS):
        with TemporaryDirectory(prefix="soc-gateway-perf-", dir=db_dir) as temporary:
            path = Path(temporary) / "soc.sqlite3"
            if memory:
                runs.append(measure_memory(path, shadow=shadow))
            else:
                runs.append(measure(path, shadow=shadow, sequence=sequence, parameters=parameters, mcp=mcp,
                                    breakers=breakers, inventory=inventory))
    return {
        "revision": revision,
        "environment": {
            "os": platform.system(), "release": platform.release(), "arch": platform.machine(),
            "cpus": os.cpu_count(), "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
            "fastapi": version("fastapi"), "httpx": version("httpx"), "pydantic": version("pydantic"),
        },
        "p95_ms": max(run["overhead"]["p95_ms"] for run in runs),
        "runs": runs,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--baseline", type=Path, help="Clean reference checkout on the same runner")
    mode.add_argument("--strict", action="store_true", help="Require the nightly and pre-release budget")
    parser.add_argument("--shadow", action="store_true", help="Measure the candidate with policy shadowing enabled")
    workload = parser.add_mutually_exclusive_group()
    workload.add_argument("--sequence", action="store_true", help="Exercise full sequence windows and all predicates")
    workload.add_argument("--parameters", action="store_true", help="Exercise canonical schemas, URL/regex checks and durable tool rate limits")
    workload.add_argument("--mcp", action="store_true", help="Exercise verified MCP metadata, tool pins and dispatch")
    workload.add_argument("--memory", action="store_true", help="Exercise encrypted delegated memory writes and reads")
    workload.add_argument("--breakers", action="store_true", help="Exercise enabled circuit windows and durable counters")
    workload.add_argument("--inventory", action="store_true", help="Exercise encrypted ownership, versioned tier controls and inventory scoring")
    parser.add_argument("--db-dir", type=Path, help="Parent of isolated, temporary SQLite directories")
    parser.add_argument("--revision", help="Image's source revision when running outside a Git worktree")
    args = parser.parse_args()
    if (args.sequence or args.parameters or args.mcp or args.memory or args.breakers or args.inventory) and args.baseline:
        parser.error("The selected workload compares against the strict budget only")

    repo = args.repo.resolve(strict=True)
    baseline = None
    if args.baseline:
        base = args.baseline.resolve(strict=True)
        command = [sys.executable, str(Path(__file__).resolve()), "--repo", str(base)]
        if args.db_dir:
            command.extend(("--db-dir", str(args.db_dir.resolve(strict=True))))
        baseline = json.loads(subprocess.check_output(command, cwd=base, text=True))

    candidate = suite(repo, args.db_dir, args.revision, shadow=args.shadow, sequence=args.sequence,
                      parameters=args.parameters, mcp=args.mcp, memory=args.memory, breakers=args.breakers,
                      inventory=args.inventory)
    if baseline is not None:
        require(baseline["environment"] == candidate["environment"], "Runner or dependency environment changed")
        relative_delta = 100 * (candidate["p95_ms"] / baseline["p95_ms"] - 1)
        passed = (candidate["p95_ms"] <= SAFETY_CEILING_MS
                  and candidate["p95_ms"] <= baseline["p95_ms"] * (1 + RELATIVE_LIMIT_PCT / 100))
        report = {"gate": "same_runner", "passed": passed, "p95_delta_pct": round(relative_delta, 3),
                  "max_delta_pct": RELATIVE_LIMIT_PCT, "ceiling_ms": SAFETY_CEILING_MS,
                  "baseline": baseline, "candidate": candidate}
    elif args.strict:
        passed = candidate["p95_ms"] <= STRICT_LIMIT_MS
        report = {"gate": "strict", "passed": passed, "ceiling_ms": STRICT_LIMIT_MS, "candidate": candidate}
    else:
        print(json.dumps(candidate, indent=2))
        return 0
    print(json.dumps(report, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
