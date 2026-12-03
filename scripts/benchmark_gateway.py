"""Measure durable gateway overhead with a mock upstream and fresh WAL databases."""
import argparse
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
from time import perf_counter_ns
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


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def percentiles(samples):
    ordered = sorted(samples)
    return {f"p{p}_ms": round(ordered[math.ceil(p * len(ordered) / 100) - 1] / 1e6, 3)
            for p in (50, 95, 99)}


def provision(client, admin, *, shadow):
    rules = [
        {"kind": "tool", "name": "catalog_lookup", "targets": ["SKU-100"], "tasks": ["sales"], "cost_units": 1},
        {"kind": "tool", "name": "discount_apply", "targets": ["SKU-100"], "tasks": ["sales"], "cost_units": 3,
         "require_approval": True},
        {"kind": "llm", "name": "chat_completions", "targets": [MODEL], "tasks": ["sales"], "cost_units": 1},
        {"kind": "memory", "name": "memory_read", "targets": ["demo_memory"], "tasks": ["sales"]},
        {"kind": "memory", "name": "memory_write", "targets": ["demo_memory"], "tasks": ["sales"]},
    ]
    response = client.post("/admin/agents", headers=admin, json={
        "name": "Fixture sales agent", "framework": "python",
        "integrations": ["mcp_stdio", "llm_proxy", "runtime_sdk"], "policy": {"rules": rules},
    })
    require(response.status_code == 201, f"Agent setup returned HTTP {response.status_code}")
    agent = response.json()
    if shadow:
        agent_path = f"/admin/agents/{agent['agent_id']}"
        candidate_rules = [rule for rule in rules if rule["kind"] != "llm"]
        draft = client.post(f"{agent_path}/policy-drafts", headers=admin, json={
            "expected_version": 1, "policy": {"rules": candidate_rules},
        })
        require(draft.status_code == 201, f"Shadow draft returned HTTP {draft.status_code}")
        change = draft.json()
        selected = client.put(f"{agent_path}/shadow", headers=admin, json={
            "change_id": change["change_id"], "candidate_digest": change["candidate_digest"],
        })
        require(selected.status_code == 200, f"Shadow selection returned HTTP {selected.status_code}")
    response = client.post("/admin/sessions", headers=admin, json={
        "agent_id": agent["agent_id"], "approved_task": "sales", "budget_limit": 200_000,
    })
    require(response.status_code == 201, f"Session setup returned HTTP {response.status_code}")
    return {"Authorization": f"Bearer {agent['agent_token']}", "X-SOC-Session": response.json()["session_id"]}


def measure(db_path, *, shadow):
    import httpx
    from fastapi.testclient import TestClient
    from app.config import Settings
    from app.gateways import llm
    from app.main import create_app

    settings = Settings(db_path=db_path, admin_key=secrets.token_urlsafe(32),
                        upstream_url=UPSTREAM_URL, upstream_key=secrets.token_urlsafe(32),
                        upstream_model=MODEL, enable_external_llm=True)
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

    def mock_client(*args, **kwargs):
        return httpx.Client(*args, **kwargs, transport=httpx.MockTransport(mock_upstream))

    provider_http = SimpleNamespace(Client=mock_client, RequestError=httpx.RequestError,
                                    TimeoutException=httpx.TimeoutException, HTTPStatusError=httpx.HTTPStatusError)
    app = create_app(settings)
    with patch.object(llm, "httpx", provider_http), TestClient(app) as client:
        headers = provision(client, admin, shadow=shadow)
        for index in range(WARMUP + SAMPLES):
            headers["X-SOC-Request-ID"] = f"phase0-perf-{index:04d}"
            start = perf_counter_ns()
            response = client.post("/v1/chat/completions", headers=headers, json=body)
            elapsed = perf_counter_ns() - start
            require(response.status_code == 200, f"Completion {index} returned HTTP {response.status_code}")
            decision_id = response.headers.get("X-SOC-Decision-ID")
            require(decision_id and decision_id not in decision_ids, "Missing or duplicate decision ID")
            decision_ids.add(decision_id)
            require(len(provider_times) == index + 1, "Expected exactly one mock execution per completion")
            if index >= WARMUP:
                totals.append(elapsed)
                overheads.append(elapsed - provider_times[-1])
        audit = client.get("/admin/audit/verify", headers=admin)
        require(audit.status_code == 200 and audit.json()["status"] == "verified", "Audit verification failed")
        if shadow:
            report = client.get("/admin/shadow/report?group_by=tool", headers=admin)
            require(report.status_code == 200, "Shadow report unavailable")
            (row,) = report.json()["rows"]
            require(row["would_deny"] == row["effective_allow"] == WARMUP + SAMPLES,
                    "Shadow report did not record one hypothetical denial per effective ALLOW")
        with app.state.core.db.read() as connection:
            require(connection.execute("PRAGMA journal_mode").fetchone()[0] == "wal", "SQLite WAL unavailable")
            decisions, charge = connection.execute(
                "SELECT COUNT(*), SUM(cost_units) FROM decisions WHERE decision='ALLOW' AND state='succeeded'"
            ).fetchone()
            outcomes = connection.execute("SELECT COUNT(*) FROM outcomes WHERE status='SUCCEEDED'").fetchone()[0]
            charged = connection.execute("SELECT budget_used FROM sessions").fetchone()[0]
            require(decisions == outcomes == WARMUP + SAMPLES, "Durable decisions and outcomes are incomplete")
            require(charged == charge and charged > 0, "Session charge does not balance")
    return {"samples": len(overheads), "warmup": WARMUP, "errors": 0,
            "overhead": percentiles(overheads), "end_to_end": percentiles(totals),
            "mock_callback": percentiles(provider_times[WARMUP:]), "journal": "verified",
            "decisions_and_outcomes": decisions, "shadow_enabled": shadow}


def suite(repo, db_dir, revision, *, shadow=False):
    if revision is None:
        revision = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
    # Choose the checked-out implementation before importing the app.
    sys.path.insert(0, str(repo))
    runs = []
    for _ in range(RUNS):
        with TemporaryDirectory(prefix="soc-gateway-perf-", dir=db_dir) as temporary:
            runs.append(measure(Path(temporary) / "soc.sqlite3", shadow=shadow))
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
    parser.add_argument("--db-dir", type=Path, help="Parent of isolated, temporary SQLite directories")
    parser.add_argument("--revision", help="Image's source revision when running outside a Git worktree")
    args = parser.parse_args()

    repo = args.repo.resolve(strict=True)
    baseline = None
    if args.baseline:
        base = args.baseline.resolve(strict=True)
        command = [sys.executable, str(Path(__file__).resolve()), "--repo", str(base)]
        if args.db_dir:
            command.extend(("--db-dir", str(args.db_dir.resolve(strict=True))))
        baseline = json.loads(subprocess.check_output(command, cwd=base, text=True))

    candidate = suite(repo, args.db_dir, args.revision, shadow=args.shadow)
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
