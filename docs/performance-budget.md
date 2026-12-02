# Gateway performance budget

Phase 0 measurement on 2026-12-02. The audited runtime commit is `fe134f0eb614737a76dcbcdd2b19383aad9b0cd7`. The measurement ran locally after the instructions-only commit `c04a7dc`.

## Measured workload

- Windows AMD64 with eight logical CPUs, Python 3.12.10, SQLite 3.49.1, FastAPI 0.165.0 and HTTPX 0.29.0. A fresh temporary database was initialized in WAL mode for each run.
- One registered synthetic agent and one server-issued lease per run. All requests went sequentially through `POST /v1/chat/completions` with a unique request ID and a fixed configured-model chat body capped at 32 output tokens.
- The gateway used the configured-upstream adapter and an in-process `httpx.MockTransport`. The mock used generated fixture credentials and a reserved `.invalid` endpoint. The default detector lifecycle ran during the test. [HTTPX transports](https://www.python-httpx.org/advanced/transports/)
- Each run warmed up with 30 calls and measured 200 additional calls. The nearest-rank percentile is calculated from `perf_counter_ns`. Gateway overhead is each TestClient round trip minus the measured time inside that request's mock callback. This includes ASGI/TestClient transport, request normalization, authorization, WAL commit, response checks and outcome recording. Network/TLS, real inference, production stores and concurrent tenants are outside this workload.
- In both runs all 230 calls completed with HTTP 200, a decision ID, one mock invocation, one durable decision and one outcome per call. Total stored charges matched session budget usage. The full journal verified after each run.

| Run | Overhead p50 ms | Overhead p95 ms | Overhead p99 ms | End-to-end p50 ms | End-to-end p95 ms | End-to-end p99 ms | Mock callback p95 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 38.028 | 50.563 | 61.245 | 38.101 | 50.679 | 61.321 | 0.166 |
| 2 | 38.477 | 49.172 | 64.439 | 38.552 | 49.318 | 64.540 | 0.147 |

The conservative starting reference is the higher measured p95, **50.563 ms**. The local mock-catalogue numbers in [evaluation-results.json](evaluation-results.json) use a different endpoint and timing boundary. Preserve them as their own series.

## Proposed gates

| Gate | Threshold and procedure | Owner and timing |
| --- | --- | --- |
| Relative CI regression | Fail if candidate p95 exceeds baseline p95 by **30%**. Use separate clean checkouts and equivalent pinned runtime, engine topology, request shape and mock. Run the base and candidate sequentially in the same job without other benchmark work running. Give each its own database and warmup. Use the higher p95 of two fresh runs for each revision. | Repository CI on pull requests comparing target `main` with the candidate SHA. On direct pushes to `main`, compare `HEAD~1` with `HEAD`. |
| Absolute safety ceiling | Fail when p95 exceeds **126.408 ms**, initially 2.5 times the Phase 0 reference. Ratchet against a reviewed reference and record any rebasing with workload, hardware and measurement evidence. | Repository CI alongside relative checks. Establish the comparable Linux runner reference when the benchmark is wired in Phase 1.0. |
| Strict gateway budget | Require **p95 at or below 65 ms** and zero failed requests, missing outcomes, duplicate mock calls or audit verification failures for the declared sequential workload. Keep p50 and p99 in the report to expose tail drift. Treat environment/setup differences as an invalid measurement and surface them for review. | Maintainers own the threshold. Run on a pinned Linux image nightly at 02:30 UTC (05:30 UTC+3) and as a required pre-release job using the release candidate image. Record runtime, database and runner metadata with the artifact. |

The Windows measurements support the initial numeric targets. The Linux runner, Docker storage and restore and the gates themselves require verification in their approved sub-phases. Treat the targets as a local engineering budget until Linux calibration and representative concurrent load are documented. Maintain separate metrics for provider latency, lock contention under load and the end-to-end user experience. CI uses mock inference and fixture credentials.

## Reproduce the Phase 0 measurement

Run from the repository root in PowerShell with its installed Python dependencies. The inline diagnostic uses temporary SQLite files and makes zero upstream network requests.

```powershell
@'
import json
import math
import os
import platform
import sqlite3
from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter_ns
from types import SimpleNamespace
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient
from app.gateways import llm
from app.main import create_app
from tests.conftest import policy, register
from tests.test_configured_inference import configured

WARMUP, SAMPLES, RUNS = 30, 200, 2

def percentiles(values):
    ordered = sorted(values)
    return {f"p{p}_ms": round(ordered[math.ceil(p * len(ordered) / 100) - 1] / 1e6, 3)
            for p in (50, 95, 99)}

def measure(path):
    settings = configured(path)
    admin = {"Authorization": f"Bearer {settings.admin_key}"}
    manifest = policy()
    next(rule for rule in manifest["rules"] if rule["kind"] == "llm")["targets"] = [settings.upstream_model]
    provider_times, totals, overheads = [], [], []
    body = {"model": settings.upstream_model,
            "messages": [{"role": "user", "content": "lookup SKU-100"}], "max_tokens": 32}

    def mock_upstream(request):
        start = perf_counter_ns()
        assert str(request.url) == settings.upstream_url
        assert request.headers["Authorization"] == f"Bearer {settings.upstream_key}"
        assert json.loads(request.content)["model"] == settings.upstream_model
        response = httpx.Response(200, json={
            "id": "mock-completion", "model": settings.upstream_model,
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
        agent, authorization = register(client, admin, budget=200_000, agent_policy=manifest)
        headers = dict(authorization, **{"X-SOC-Session": agent["session_id"]})
        for index in range(WARMUP + SAMPLES):
            headers["X-SOC-Request-ID"] = f"phase0-perf-{index:04d}"
            start = perf_counter_ns()
            response = client.post("/v1/chat/completions", headers=headers, json=body)
            elapsed = perf_counter_ns() - start
            assert response.status_code == 200, f"Unexpected completion status {response.status_code}"
            assert response.headers.get("X-SOC-Decision-ID") and len(provider_times) == index + 1
            if index >= WARMUP:
                totals.append(elapsed)
                overheads.append(elapsed - provider_times[-1])
        audit = client.get("/admin/audit/verify", headers=admin)
        assert audit.status_code == 200 and audit.json()["status"] == "verified"
        with app.state.core.db.read() as connection:
            assert connection.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
            assert connection.execute("SELECT COUNT(*) FROM decisions WHERE decision='ALLOW'").fetchone()[0] == WARMUP + SAMPLES
            assert connection.execute("SELECT COUNT(*) FROM outcomes").fetchone()[0] == WARMUP + SAMPLES
            charged = connection.execute("SELECT budget_used FROM sessions").fetchone()[0]
            expected = connection.execute("SELECT SUM(cost_units) FROM decisions").fetchone()[0]
            assert charged == expected and charged > 0
    return {"samples": len(overheads), "warmup": WARMUP, "errors": 0,
            "overhead": percentiles(overheads), "end_to_end": percentiles(totals),
            "mock_callback": percentiles(provider_times[WARMUP:]), "journal": "verified",
            "decisions_and_outcomes": WARMUP + SAMPLES}

reports = []
for index in range(RUNS):
    with TemporaryDirectory(prefix="soc-phase0-perf-") as directory:
        reports.append(measure(Path(directory)))
        print(json.dumps({"run": index + 1, **reports[-1]}), flush=True)
print(json.dumps({"os": platform.system(), "release": platform.release(), "machine": platform.machine(),
                  "cpus": os.cpu_count(), "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
                  "fastapi": version("fastapi"), "httpx": version("httpx"), "runs": RUNS}), flush=True)
'@ | .\.venv\Scripts\python.exe -
```

For a comparable run on Linux, use the same script with the checkout's Python interpreter, pinned dependencies and an isolated writable temporary directory. Record the host, dependency versions, commit and both JSON run summaries. Review count parity and the verified journal before publishing a baseline.
