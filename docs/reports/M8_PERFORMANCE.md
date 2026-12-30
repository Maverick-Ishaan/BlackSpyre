# M8 Performance & Benchmark Report

- **Reference Machine:** Windows 11 Build `26300`, `i5-13450HX` (10C/16T), `15.69 GB` RAM, Python `3.12.9`
- **Methodology:** Disposable SQLite WAL DB (`batch_size=64`), `N=200` synthetic filesystem envelopes + `N=200` `DurableSpool` writes + full M5 golden chain export/verify + `10.0 s` sustained ingest soak with periodic TTL eviction.

## Benchmark Results

| Metric | Measured Value |
| --- | --- |
| Spool write rate | `574.5 EPS` (`124,072` bytes for 200 records ≈ `620 B/record`) |
| Core ingestion throughput | `364.6 EPS` (`p50: 2.57 ms`, `p95: 3.30 ms`) |
| Detection evaluation | avg `0.017 ms`, p95 `0.027 ms` |
| Correlation evaluation | avg `0.055 ms`, p95 `0.096 ms` |
| Risk recomputation | avg `0.856 ms` |
| Evidence bundle export | `37.87 ms` |
| Standalone bundle verification | `2.72 ms` (`VERIFIED`) |
| DB size (200 events + golden chain) | `1,204.0 KB` |
| Soak test (`10.0 s` continuous) | `3,063` events (`306.2 EPS`), `0` errors, threads `2 → 2`, DB `6,424.0 KB` |
| UI initial JS bundle (after Cytoscape lazy-load) | `316.49 kB` (`89.79 kB` gzip) — down **59%** from `773.24 kB` |
| UI lazy graph chunk (`AttackGraph`) | `455.59 kB` (`146.31 kB` gzip) |
| Vite production build time | `1.04 s` |

## 30-Minute Continuous Bounded Soak Test

- **Date:** 2026-12-30
- **Duration:** `1,801.61 s` (`30m02s`, `31` samples at `60 s` intervals; clean exit `0` for both processes)
- **Topology:** Isolated unprivileged `Core` (`pid=52968`, loopback API + gRPC + disposable SQLite WAL) and `Sensor` (`pid=34608`, real Windows `Application`/`System` Event Log + optional Sysmon probe + scoped 30-slot benign `ReadDirectoryChangesW` directory + `8 MB` / `2,000`-event `DurableSpool`). Hot graph bounded to `max_nodes=400`, `max_edges=800`, `ttl_seconds=180` with `evict()` every `30 s`.
- **Workload:** Continuous benign Windows Event Log activity, 1 harmless rotating benign file write every `10 s` (30 slots → 300 s cycle > `180 s` TTL), `15` deterministic `LAB_REPLAY` cycles (1 every `120 s` alternating `golden_attack_chain`, `m5_deception_golden_chain`, `starter_sysmon_network`, `starter_sysmon_process`), live SSE probe + circuit-breaker check every `60 s`, and worker stats/`PRAGMA quick_check` every `2 s`.

| Metric | Start | Peak | End | Avg / Notes |
| --- | --- | --- | --- | --- |
| Events ingested | `0` | `422` | `422` | `410` real observed + `12` unique `LAB_REPLAY` (`15` runs deduped) |
| Events/sec (EPS) | `1.06` | `1.06` | `0.24` | Overall `0.234 EPS`, interval avg `0.24 EPS` (warmup excluded) |
| Findings / Correlations / Incidents / Risk deltas | `0 / 0 / 0 / 0` | `10 / 6 / 3 / 42` | `10 / 6 / 3 / 42` | Stable flat from `t=600 s` through `t=1800 s` |
| Core CPU % (Win32 `GetProcessTimes`) | `1.04%` | `1.46%` | `1.19%` | Avg `1.13%` (`21.344 s` total CPU) |
| Sensor CPU % (Win32 `GetProcessTimes`) | `1.14%` | `1.14%` | `0.40%` | Avg `0.52%` (`9.672 s` total CPU) |
| Core RSS (`WorkingSetSize`, MB) | `71.31` | `78.47` | `78.47` | Avg `75.35` (`0–10m: +3.53`, `10–20m: +1.20`, `20–30m: +2.43 MB`)* |
| Sensor RSS (`WorkingSetSize`, MB) | `46.54` | `47.09` | `47.09` | Avg `46.89` (`+0.55 MB` total; flat `47.0 MB` from `t=543 s`) |
| Core threads | `4` | `6` | `6` | Avg `5.94` (flat at `6` for final `29 min`) |
| Sensor threads | `4` | `4` | `4` | Avg `4.00` (completely flat) |
| Core handles (`GetProcessHandleCount`) | `280` | `280` | `277` | Avg `277.68` |
| Sensor handles (`GetProcessHandleCount`) | `193` | `193` | `193` | Avg `192.94` |
| SQLite DB data (`soak.db`) | `462,848 B` | `2,093,056 B` | `2,093,056 B` | `+1.55 MB` (`0–10m: 1.23 MB`, `20m: 1.68 MB`, `30m: 2.09 MB`) |
| SQLite WAL (`soak.db-wal`) | `123,632 B` | `4,169,472 B` | `4,169,472 B` | Plateaued at default 1,000-page autocheckpoint (`~4.0 MB`) |
| Graph hot nodes / edges | `0 / 0` | `40 / 42` | `33 / 35` | Flat `33n / 35e` for final `19 min` |
| Graph TTL evictions | `0` | `985` | `985` | `0 → 243 → 615 → 985` |
| Spool depth / bytes | `0 / 0 B` | `0 / 0 B` | `0 / 0 B` | `410` observed / `410` spooled / `410` acked |
| Dropped / Replayed events | `0 / 0` | `0 / 0` | `0 / 0` | Zero silent loss |
| SSE health & latency | `7.83 ms` | `29.58 ms` | `5.90 ms` | `31/31` OK (`0` failures), min `2.47 ms`, avg `8.96 ms` |
| SQLite `PRAGMA quick_check` | `ok` | — | `ok` | Circuit breaker `CLOSED`; `0` Core/Sensor/monitor errors; empty stderr |

\* **Diagnosed Core RSS note (`+7.16 MB` over `30 min`):** Follow-up `tracemalloc` over `1,000` benign FS events + TTL evictions showed `+330.7 KB` total Python heap delta (`~66 KB` from the 3 capped `deque(maxlen=1000)` latency buffers in detection/correlation/risk engines, plus `+52.7 KB` from `event_id` strings accumulated on long-lived `host:`/`file:` nodes' `GraphNode.evidence_event_ids` tuples to preserve full provenance). The remaining RSS growth is consistent with SQLite page-cache / DB growth (`0.59 MB → 6.26 MB` total DB+WAL) and diagnostic polling (`open_reader_connection()` + `PRAGMA quick_check` every `2 s`, `900×`). No crash, handle leak, or thread leak occurred. Normalizing `evidence_event_ids` out of long-lived `host:` nodes into a junction table is noted as a post-MVP scaling optimization for multi-day high-EPS deployments.
