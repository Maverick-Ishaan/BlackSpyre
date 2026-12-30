# M8 Verification Report

- **Date:** 2026-12-30
- **Baseline Host:** Windows 11 Home Single Language (Build `26300`, x64), `13th Gen Intel Core i5-13450HX` (10C/16T), `15.69 GB` RAM, `119.44 GB` free disk (`D:`)
- **Toolchains:** Python `3.12.9`, Node.js `v24.11.1`, `npm 11.6.2`
- **Codebase Inventory:** `125` Python source files, `33` Python test files, `17` UI source files, `38` installed Python packages
- **Config SHA-256 Baseline:**
  - `core.yaml`: `aa173f4fdc175b094bd7e04b80ce61b76c821789ee7d2585712dc005fc3fdf4b`
  - `sensor.yaml`: `7d9bf8fd3ceebfa7a3c26de2e2bdd126dc954d89927798d4591505ad3d5507ca`
  - `scoring.yaml`: `b8bf6b0913b8b1cac95c940d014e1cdcbe73092ddb07cca6bcede43fc31649c5`
  - `policy.yaml`: `2439271e2538e51ef435f8d60f5eddba1bae876a87042536265df8ce7bd40e83`

## Verification Layers Executed
- **Tier 1 (Unit / Contract / Integration / Golden):** Full M0–M7 pytest + contract AST + Protobuf + OpenAPI drift checks.
- **Tier 2 (Benign Windows E2E):** Live proofs for M1 (telemetry/spool/replay), M2 (validation marker rule), M3 (honest graph rebuild), M5 (canary suppression/edit/degrade/teardown), M6 (validation incident/export/verify/tamper), M7 (zero-mutation proof).
- **Tier 3 (Resilience & Adversarial):** Spool overflow + priority + corrupt tail, malformed/XXE/invalid-origin telemetry, gRPC auth/dedup, WAL concurrency + restart rebuild, bad/oversized/duplicate/bad-regex rules, graph cycles/bounds/PID reuse, risk flood/decay bounds, hostile CORS, unauthenticated SSE, extra shell fields (`422`), exhaustive 6×6 state matrix, seeded fuzz over canary paths.
- **Benign Baseline & Soak:** `100` real Windows Event Log records (`0` FP incidents/correlations), `10.0 s` continuous burst soak (`3,063` events, `0` errors, threads `2 → 2`), and **`30m02s` (`1,801.61 s`) continuous dual-process bounded soak** (`422` ingested = `410` real observed/spooled/acked + `12` unique `LAB_REPLAY` across `15` deduped cycles, `0` dropped, `0` errors, `985` graph TTL evictions holding `33n/35e` flat, `31/31` SSE OK avg `8.96 ms`, `PRAGMA quick_check=ok`, clean teardown). See [M8_PERFORMANCE.md](M8_PERFORMANCE.md) for the full table and diagnosed `+7.16 MB` Core RSS / `evidence_event_ids` scaling note.
