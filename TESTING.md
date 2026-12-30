# Three-Tier Verification Harness

BlackSpyre organizes testing into three deterministic, safe verification tiers:

## Tier 1 — Deterministic Replay & CI (`unit`, `contract`, `integration`, `golden`)
- Pure domain/config/logging/secret/path/chain/approval unit tests.
- AST architecture-boundary tests (`tests/contract/test_architecture_boundaries.py`) enforcing pure domain/ports, `sqlite3` confined to `core/storage/`, zero `eval`/`exec`/`shell=True`, and Protobuf drift checks.
- Fixed-clock golden end-to-end chains:
  - `tests/golden/test_m3_golden_attack_chain.py`
  - `tests/golden/test_m5_deception_golden.py`
  - `tests/golden/test_m6_golden_incident.py`
  - `tests/golden/test_m7_golden_response.py`
- Frontend Vitest suite (`ui/tests/`), Prettier, TypeScript `tsc --noEmit`, ESLint, and Vite build.

## Tier 2 — Benign Windows E2E Simulations (`tests/simulations/`)
- Purpose-built harmless proofs operating exclusively on temporary BlackSpyre-owned directories:
  - `m1_live_e2e_proof.py` — live Windows Event Log & `ReadDirectoryChangesW`
  - `m2_live_detection_proof.py` — isolated validation rule `bs.test.m2_validation_marker_file`
  - `m3_live_graph_risk_proof.py` — live graph rebuild with zero fabricated processes
  - `m5_live_deception_proof.py` — canary provision suppression, external edit detection, `DEGRADED`, clean teardown (`0` leftovers)
  - `m6_live_incident_proof.py` — validation incident, export, standalone verify, tampered-copy failure
  - `m7_live_zero_mutation_proof.py` — live incident → recommendation → simulation (`host_mutation_performed=false`, file unchanged)

## Tier 3 — Resilience, Security & Property Testing (`tests/resilience/`)
- `test_m8_spool_and_transport.py` — spool overflow/priority/corrupt tail, malformed telemetry/XXE, gRPC auth rejection & dedup, concurrent WAL read/write & restart rebuild.
- `test_m8_adversarial_engines.py` — malformed/oversized/duplicate/bad-regex rules, graph cycles & bounds, PID reuse, risk duplicate flood & decay, hostile CORS, unauthenticated SSE, extra shell fields (`422`), exhaustive 6×6 `IncidentState` matrix, seeded fuzz over canary relative names.
