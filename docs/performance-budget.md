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

## CI gates

| Gate | Threshold and procedure | Owner and timing |
| --- | --- | --- |
| Relative CI regression | Fail if candidate p95 exceeds baseline p95 by **30%**. Use separate clean checkouts and equivalent pinned runtime, engine topology, request shape and mock. Run the base and candidate sequentially in the same job without other benchmark work running. Give each its own database and warmup. Use the higher p95 of two fresh runs for each revision. | Repository CI on pull requests comparing target `main` with the candidate SHA. On direct pushes to `main`, compare `HEAD~1` with `HEAD`. |
| Absolute safety ceiling | Fail when p95 exceeds **126.408 ms**, initially 2.5 times the Phase 0 reference. Ratchet against a reviewed reference and record any rebasing with workload, hardware and measurement evidence. | Repository CI alongside relative checks. Establish the comparable Linux runner reference when the benchmark is wired in Phase 1.0. |
| Strict gateway budget | Require **p95 at or below 65 ms** and zero failed requests, missing outcomes, duplicate mock calls or audit verification failures for the declared sequential workload. Keep p50 and p99 in the report to expose tail drift. Treat environment/setup differences as an invalid measurement and surface them for review. | Maintainers own the threshold. Run on a pinned Linux image nightly at 02:30 UTC (05:30 UTC+3) and as a required pre-release job using the release candidate image. Record runtime, database and runner metadata with the artifact. |

The Windows measurements support the initial numeric targets. The Linux runner, Docker storage and restore and the gates themselves require verification in their approved sub-phases. Treat the targets as a local engineering budget until Linux calibration and representative concurrent load are documented. Maintain separate metrics for provider latency, lock contention under load and the end-to-end user experience. CI uses mock inference and fixture credentials.

## Run the benchmark

Both gates run the same [benchmark script](../scripts/benchmark_gateway.py).
Each of two fresh databases per revision gets 30 warmup requests and 200
timed requests. The report contains the higher p95, both p50/p95/p99 sets,
runtime versions, the revision and durable request and audit counts.

Use the installed Python environment from a clean checkout. To compare with
the main parent on the same machine, keep both worktrees on the same
filesystem and run the revisions sequentially.

```sh
git worktree add --detach ../soc-perf-base HEAD~1
python scripts/benchmark_gateway.py --baseline ../soc-perf-base
git worktree remove ../soc-perf-base
```

Run `python scripts/benchmark_gateway.py --strict` for the strict p95 gate in
the installed environment. The checks verify one durable decision and
outcome per successful operation, exactly one mock upstream invocation, the
charged budget, WAL mode and journal integrity. A gate failure exits
nonzero. Use an idle machine for comparative measurements. For the same workload with a
candidate policy attached, run `python scripts/benchmark_gateway.py --strict --shadow`.
The mock completions must still dispatch through the effective policy. The
report must also record one hypothetical denial for each completion.

Run `python scripts/benchmark_gateway.py --strict --sequence` and
`python scripts/benchmark_gateway.py --strict --sequence --shadow` for the
maximum bounded sequence workload. Each timed completion sees 64 prior
gateway claims over the full 900-second window and evaluates four predicates
per configured policy. A controlled clock advances the history window so the
number of rows stays constant. The candidate denies hypothetically and the
effective policy dispatches to the mock. These modes use the same 65 ms
p95 ceiling and conservation checks as the stateless modes.

Run `python scripts/benchmark_gateway.py --strict --parameters` to measure the catalogue tool with a compiled JSON Schema, regex, fixed destination check, and durable rate accounting. Add `--shadow` to check a candidate with a tighter quota. Both modes verify one outcome and one rate charge per committed claim as well as the same strict p95 ceiling.

Run `python scripts/benchmark_gateway.py --strict --mcp` for the registered MCP tool workload. Use `--shadow` to include candidate evidence. Both modes verify the real gateway's per-claim pin, live mock metadata and tool execution, budget conservation, and journal. Time spent probing and validating mock metadata stays in the measured overhead.

[Repository CI](../.github/workflows/ci.yml) compares separate checkouts at
the PR base and head, or the parent and head on a push to `main`, using one
`ubuntu-24.04` runner and one Python environment. The JSON report is the
`gateway-relative` artifact. The pinned Linux
[strict workflow](../.github/workflows/performance.yml) runs nightly and on
`v*` tags. Run it against the release candidate ref before publishing, or
call it from a release workflow as a required predecessor to publishing.
It measures inside the candidate Docker image as the image's non-root user,
with an isolated named volume and networking disabled. It measures stateless
full-window sequence, parameter-policy, and MCP workloads, each with and without Shadow. The
`gateway-strict` artifact records the report and image ID.
