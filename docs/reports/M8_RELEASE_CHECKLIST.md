# M8 Release Acceptance Gates Checklist

| Gate | Status | Notes |
| --- | --- | --- |
| Determinism | **PASS** | All M3/M5/M6/M7 fixed-clock golden tests pass; Rule/Policy/Incident hashes deterministic. |
| Correctness | **PASS** | Complete M0–M8 pytest suite green (`1` env-limited symlink skip). |
| False-Positive Baseline | **PASS** | `100` real Windows Event Log records → `0` FP correlations/incidents; `50` expected benign `dcom_10016` informational events documented. |
| Resilience / Loss Accounting | **PASS** | Spool overflow accounting, priority retention, corrupt tail tolerance, gRPC auth/dedup, WAL concurrency/rebuild all pass. |
| Graph Integrity | **PASS** | Cycle bounds, PID reuse separation, rebuild equality, and pinned subgraph survival past TTL eviction pass. |
| Security / Policy | **PASS** | Zero prohibited primitives in response/core; `CONTROLLED_AUTO` fails closed; auth/CSRF/CSP/CORS/origin isolation verified. |
| Evidence Integrity | **PASS** | Standalone DB-free verifier catches modified/missing/unexpected/reordered/schema-invalid bundles. |
| Real-Time UI | **PASS** | SSE monotonic cursors, `Last-Event-ID` replay, stale resync, live `56.5 ms` push verified; Cytoscape lazy-loaded (`-59%` initial bundle). |
| Benign Windows E2E | **PASS** | Live M1/M2/M3/M5/M6/M7 proofs green with zero leftovers and zero host mutation. |
| Performance / Overhead | **PASS** | Short benchmarks (`364.6 EPS`), `10 s` burst soak (`306.2 EPS`), and `30m02s` continuous dual-process soak (`422` events, `0` dropped, `0` errors, `985` graph TTL evictions, flat threads/handles, `31/31` SSE OK) all pass. Low-rate Core RSS drift (`+7.16 MB / 30m`) diagnosed via `tracemalloc` (`evidence_event_ids` provenance + SQLite/diagnostic cache) and documented in `M8_PERFORMANCE.md`. |
| Code / Contract Quality | **PASS** | `ruff`, `ruff format`, `mypy --strict`, `tsc`, `eslint`, `prettier`, Protobuf & OpenAPI drift checks all green. |

**Recommendation:** **RELEASE CANDIDATE** (local-first Windows defensive MVP, `SIMULATE_ONLY`).
