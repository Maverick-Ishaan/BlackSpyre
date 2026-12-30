# BlackSpyre

**BlackSpyre is a Windows-first, local-first adaptive cyber-defense platform for endpoint telemetry, deterministic behavioral detection, causal correlation, explainable dynamic risk, benign deception, incident investigation, tamper-evident evidence, and policy-gated defensive response simulation.**

> **Status:** `v0.1.0` — MVP / release candidate (research & portfolio defensive platform).  
> **Safety Mode:** `SIMULATE_ONLY` — no real host containment or destructive actions are performed.  
> **Philosophy:** *Observe aggressively. Respond conservatively.*

---

## Overview

BlackSpyre models how a modern Windows defensive platform observes endpoint activity, connects related behaviors into causal attack chains, explains every suspicion deterministically, preserves tamper-evident investigation records, and gates defensive responses through strict safety policy.

It runs **unprivileged on localhost (`127.0.0.1`)** as privilege-separated Sensor, Core/API, and browser console components — with **zero LLMs inside detection, scoring, authorization, or enforcement**.

## Why BlackSpyre

Most educational security projects stop at a rule matcher, a static log viewer, or an opaque ML score. BlackSpyre focuses on the systems engineering behind **trustworthy, explainable endpoint defense**:

- **Deterministic Core:** Every detection, correlation, risk delta, incident promotion, policy verdict, and approval check is reproducible, testable, and auditable.
- **Explainability Everywhere:** Findings, correlations, entity risk scores, incident promotions, and response verdicts expose structured `WHY` reconstructions linked directly to immutable canonical events.
- **Honest Telemetry Semantics:** When Windows `ReadDirectoryChangesW` reports a file change without process identity, BlackSpyre records `UNKNOWN_NO_PROCESS_CONTEXT` instead of fabricating process attribution.
- **Strict Origin Isolation:** `LIVE` telemetry and `LAB_REPLAY` test scenarios are tagged end-to-end and never merged inside correlation, incidents, deception, or approvals.
- **Safety by Architecture:** Response execution stops at `SimulationResponseExecutor` (`SIMULATE_ONLY`). `CONTROLLED_AUTO` and arbitrary shell primitives are absent and fail closed.

## Key Capabilities

- **Windows Telemetry Pipeline:** Native Windows Event Log (`win32evtlog`), scoped `ReadDirectoryChangesW` watcher, optional Sysmon XML adapter (graceful degradation when absent), ACK-gated crash-safe `DurableSpool`, and authenticated localhost gRPC/Protobuf (`telemetry.v1`).
- **Declarative Detection Engine:** Pure-data YAML Rule IR (`10` active atomic rules) with bounded operators, fail-closed rule validation/auditing, and pinned offline MITRE ATT&CK references.
- **Causal Graph & Correlation:** Bounded in-memory typed causal graph backed by SQLite WAL with deterministic restart rebuild, TTL eviction, and `5` bounded temporal/graph correlation rules.
- **Immutable Dynamic Risk Ledger:** Explainable active risk (`0–100`) derived from immutable `RiskEvidenceDelta` rows with exponential time decay, duplicate suppression, diminishing returns, diversity bonuses, and cycle-safe propagation.
- **Benign Deception Layer:** Managed synthetic canary files/directories (`CANARY_FILE`, `CANARY_DIRECTORY`) with managed-root/reparse-point safety checks, bounded self-action suppression, zero usable credentials, and ownership-verified teardown.
- **Incident & Evidence System:** Deterministic promotion/grouping, validated state machine (`NEW`, `TRIAGING`, `INVESTIGATING`, `CONTAINED_SIMULATED`, `RESOLVED`, `REOPENED`), append-only history, subgraph pinning, `redaction-v1.0.0` export minimization, SHA-256 hash chaining, and a standalone DB-free verifier (`blackspyre evidence verify`).
- **Policy-Gated Response Simulation:** Allowlisted 6-action taxonomy locked to `SIMULATE_ONLY`, protected-target denials, no risk-alone authorization, single-use TTL digest-bound approvals, rate limits/cooldowns, and a persisted circuit breaker.
- **SOC Command Center:** Hardened FastAPI `/api/v1` + monotonic cursor SSE (`Last-Event-ID` replay, `resync_required`) + OpenAPI-generated TypeScript client + React 19 / Vite / lazy-loaded Cytoscape.js investigation console.

## Architecture

```mermaid
flowchart LR
  subgraph Host["Windows Endpoint (Unprivileged)"]
    WIN["Event Log / Scoped FS / Optional Sysmon"] --> SENS["Sensor"]
    SENS --> SPOOL["Durable Disk Spool (ACK-Gated)"]
  end

  SPOOL -->|"Auth gRPC / Protobuf (127.0.0.1)"| ING["Core Ingestion & Normalization"]
  ING --> DB[("SQLite WAL\n(Single-Writer)")]
  ING --> DET["Atomic Detection\n(YAML Rule IR)"]
  ING --> DEC["Benign Deception\nResolver"]
  ING --> GRAPH["Bounded Causal Graph\n(TTL + Rebuild)"]
  DET --> CORR["Temporal & Graph\nCorrelation"]
  DEC --> CORR
  GRAPH --> CORR
  DET --> RISK["Immutable Risk Ledger\n(Decay / Diversity / Prop.)"]
  CORR --> RISK
  RISK --> INC["Incident Engine\n(State Machine + Pinning)"]
  CORR --> INC
  INC --> EV["Tamper-Evident Evidence\n(SHA-256 Chain + Verifier)"]
  INC --> RSP["Policy-Gated Response\n(SIMULATE_ONLY)"]
  DB --> API["FastAPI /api/v1 + SSE\n(Auth / CSRF / CSP)"]
  RSP --> API
  EV --> API
  API --> UI["SOC Command Center\n(React 19 + Cytoscape.js)"]
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for package boundaries, enforced automatically by `tests/contract/test_architecture_boundaries.py`.

## Screenshots

All screenshots below are captured cleanly from the deterministic **`LAB / REPLAY | SIMULATION ONLY`** demo (`blackspyre demo --port 8443`) at `1440×900`. See [docs/screenshots/SCREENSHOTS.md](docs/screenshots/SCREENSHOTS.md) for the complete 10-screenshot gallery (including Live Activity, Finding `WHY`, Correlation `WHY`, and Evidence Verification).

| Overview | Causal Investigation |
| --- | --- |
| ![BlackSpyre Overview](docs/screenshots/01-overview.png) | ![BlackSpyre Causal Graph](docs/screenshots/05-causal-graph.png) |
| **Risk `WHY` Ledger** | **Benign Deception** |
| ![BlackSpyre Risk WHY](docs/screenshots/06-risk-why.png) | ![BlackSpyre Deception](docs/screenshots/07-deception.png) |
| **Incident Investigation** | **Response Center (`SIMULATION ONLY`)** |
| ![BlackSpyre Incident](docs/screenshots/08-incident.png) | ![BlackSpyre Response Center](docs/screenshots/10-response-center.png) |

## How It Works

1. **Observe:** The Sensor collects native Windows Event Log records, scoped directory changes, and optional Sysmon events, writing each envelope to an ACK-gated disk spool before transport.
2. **Normalize & Persist:** Core authenticates the gRPC stream, deduplicates by `event_id`, normalizes payloads into immutable OCSF-aligned `CanonicalEvent` records, and commits via a batched SQLite WAL single-writer.
3. **Detect, Graph & Correlate:** Declarative atomic rules evaluate each event while the bounded causal graph links evidence-backed entities and temporal/graph correlation rules run strictly per `(origin_mode, endpoint_id)`.
4. **Score & Promote:** Immutable `RiskEvidenceDelta` entries feed explainable active-risk totals; deterministic incident policy groups related evidence and pins the investigation subgraph.
5. **Preserve & Simulate:** Analysts inspect the full `WHY` chain, export redacted SHA-256 hash-chained evidence bundles, and evaluate defensive response recommendations strictly inside `SIMULATE_ONLY`.

## Safety Model

- **Unprivileged by default** (Core, API, UI, and non-elevated Event Log/FS reading).
- **Loopback-only binding** (`127.0.0.1:8443` API, `127.0.0.1:50051` gRPC); non-loopback binds rejected in default config.
- **Zero arbitrary execution:** No `eval()`, `exec()`, `pickle`, `yaml.load()`, `shell=True`, or command-execution response primitives.
- **Browser hardening:** `HttpOnly; SameSite=Strict` cookies, `X-CSRF-Token`, exact-origin CORS, restrictive CSP, and inert text rendering for all telemetry.
- **Benign deception only:** Synthetic marker text with zero real or fake usable credentials, strict managed-root/reparse-point guards, and no hack-back.
- **`SIMULATE_ONLY` response boundary:** `CONTROLLED_AUTO` and real host mutations fail closed during config validation.

See [SECURITY.md](SECURITY.md), [THREAT_MODEL.md](THREAT_MODEL.md), and [RESPONSE_SAFETY.md](RESPONSE_SAFETY.md).

## Quick Start

### Prerequisites
- Windows 10/11 (x64)
- Python 3.12+
- Node.js 22+ (`npm`)
- Optional: Sysmon installed manually ([docs/SYSMON_SETUP.md](docs/SYSMON_SETUP.md)) for process, network, DNS, and registry enrichment

### Install & Launch (v0.2.0 Local Experience)
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[grpc,windows,api,dev]"
npm --prefix ui install
npm --prefix ui run build
.\.venv\Scripts\blackspyre.exe start
```

`blackspyre start` runs preflight checks, provisions distinct DPAPI-backed local secrets on first run, starts separate Core, Sensor, and API processes, waits for health, opens the SOC Console via a short-lived one-time local bootstrap exchange, and cleanly shuts down on `Ctrl+C` (or `blackspyre stop`).

Useful local lifecycle commands:
```powershell
.\.venv\Scripts\blackspyre.exe status          # human-readable (or --json)
.\.venv\Scripts\blackspyre.exe doctor          # diagnostics & remediations
.\.venv\Scripts\blackspyre.exe doctor sysmon   # optional Sysmon setup status
.\.venv\Scripts\blackspyre.exe logs            # redacted recent logs
.\.venv\Scripts\blackspyre.exe config show     # sanitized active config
.\.venv\Scripts\blackspyre.exe stop            # coordinated clean shutdown
```

For manual developer/debugging startup of individual processes, see [docs/MIGRATION_v0.1_to_v0.2.md](docs/MIGRATION_v0.1_to_v0.2.md) and [docs/M0_DEVELOPMENT.md](docs/M0_DEVELOPMENT.md).

## Demo Mode

Launch the isolated, self-contained demo (`LAB / REPLAY | SIMULATION ONLY`, temporary database, zero host mutation, ephemeral token discarded on exit):

```powershell
.\.venv\Scripts\blackspyre.exe demo --port 8443
```

Open `http://127.0.0.1:8443` and sign in with the one-time token printed in your terminal. Full walkthrough: [DEMO.md](DEMO.md).

## Testing & Verification

BlackSpyre uses a three-tier verification harness ([TESTING.md](TESTING.md)):

```powershell
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m blackspyre.tools.codegen_proto --check
.\.venv\Scripts\python.exe -m blackspyre.api.openapi_export --check
.\.venv\Scripts\ruff.exe check src tests
.\.venv\Scripts\ruff.exe format --check src tests
.\.venv\Scripts\mypy.exe
.\.venv\Scripts\pytest.exe -m "unit or contract or integration or golden or resilience"
npm --prefix ui run typecheck
npm --prefix ui run lint
npm --prefix ui run format:check
npm --prefix ui test
npm --prefix ui run build
npm --prefix ui audit --audit-level=moderate
```

*(Note: On Windows with Vitest 4.1.12, run `npm --prefix ui test` from an uppercase drive-letter path.)*

Latest verified baseline: `103 passed, 1 skipped` (unprivileged Windows symlink creation), `9 passed` UI tests, `0` broken Python requirements (single-command `blackspyre start` manually verified on Windows).

## Performance

Measured on Windows 11 Build `26300` (`i5-13450HX`, `15.69 GB` RAM, Python `3.12.9`). Full tables: [docs/reports/M8_PERFORMANCE.md](docs/reports/M8_PERFORMANCE.md).

| Benchmark / Soak Metric | Measured Value |
| --- | --- |
| Spool write rate | `574.5 EPS` (`~620 B/record`) |
| Core ingestion throughput | `364.6 EPS` (`p50: 2.57 ms`, `p95: 3.30 ms`) |
| Detection / Correlation / Risk avg | `0.017 ms` / `0.055 ms` / `0.856 ms` |
| Evidence export / standalone verify | `37.87 ms` / `2.72 ms` (`VERIFIED`) |
| `10.0 s` burst soak | `3,063` events (`306.2 EPS`), `0` errors |
| `30m02s` (`1,801.61 s`) continuous dual-process soak | `422` ingested (`410` real + `12` unique `LAB_REPLAY`), `0` dropped, `0` errors, `985` graph TTL evictions (`33n/35e` flat), Core CPU avg `1.13%`, Sensor CPU avg `0.52%`, Sensor RSS `46.54 → 47.09 MB`, Core RSS `71.31 → 78.47 MB`, `31/31` SSE OK (avg `8.96 ms`), `PRAGMA quick_check=ok` |
| UI initial JS bundle (lazy Cytoscape.js) | `316.49 kB` (`89.79 kB` gzip; `AttackGraph` chunk `455.59 kB` / `146.31 kB` gzip) |

## Project Status

- **Version:** `0.1.0` (frozen MVP / release-candidate baseline)
- **Completed:** Foundation & Protobuf contracts, real Windows telemetry pipeline, declarative detection engine, causal graph/correlation/risk ledger, SOC Command Center, benign deception layer, incident/evidence system, policy-gated response simulation, verification harness, benign baseline, and 30-minute soak validation.
- **Not Implemented:** No commercial EDR/XDR capabilities, no multi-endpoint fleet management, no autonomous containment, and no LLM/AI in the security pipeline.

## Limitations

BlackSpyre is a **local-first research and portfolio MVP**, not a replacement for commercial EDR/XDR or enterprise security tooling. It does not prevent all cyberattacks, guarantee zero false positives, produce courtroom-certified forensic artifacts, or perform real host containment. See [LIMITATIONS.md](LIMITATIONS.md) for full details (including optional Sysmon, `ReadDirectoryChangesW` process attribution limits, tamper-evident vs asymmetrically signed evidence, and the diagnosed low-rate Core RSS / `evidence_event_ids` scaling note).

## Roadmap

Planned post-MVP milestones (not yet implemented):
- **M9:** Native C#/.NET ETW Sensor (richer process attribution without Sysmon dependency)
- **M10:** Multi-Endpoint Management & mTLS Fleet Transport
- **M11:** Advisory AI SOC Analyst (strictly read-only, outside detection and enforcement)
- **M12:** Separate Hardened Privileged Response Executor (explicitly validated opt-in `CONTROLLED_AUTO`)

## Documentation

| Document | Purpose |
| --- | --- |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Layered architecture, contracts, storage & versioning |
| [SECURITY.md](SECURITY.md) | Security posture, controls & vulnerability reporting |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Local component-compromise analysis & mitigations |
| [DETECTION_ENGINE.md](DETECTION_ENGINE.md) | Declarative YAML Rule IR & bounded correlation |
| [RISK_ENGINE.md](RISK_ENGINE.md) | Immutable risk ledger, decay, diversity & propagation |
| [DECEPTION.md](DECEPTION.md) | Benign synthetic canaries & self-action suppression |
| [INCIDENTS_AND_EVIDENCE.md](INCIDENTS_AND_EVIDENCE.md) | State machine, graph pinning, hash chain & bundles |
| [RESPONSE_SAFETY.md](RESPONSE_SAFETY.md) | Allowlisted `SIMULATE_ONLY` actions & safety gates |
| [TESTING.md](TESTING.md) | Three-tier verification harness |
| [BENIGN_BASELINE.md](BENIGN_BASELINE.md) | Real Windows false-positive baseline |
| [LIMITATIONS.md](LIMITATIONS.md) | Honest MVP limitations & environment constraints |
| [DEMO.md](DEMO.md) | Deterministic `LAB / REPLAY` demo walkthrough |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Contribution & defensive-only policy |
| [CHANGELOG.md](CHANGELOG.md) | Version history (`0.1.0`, `0.2.0` unreleased) |
| [docs/MIGRATION_v0.1_to_v0.2.md](docs/MIGRATION_v0.1_to_v0.2.md) | Upgrading from `v0.1.0` to `blackspyre start` & manual startup |
| [docs/DESKTOP_APP_ROADMAP.md](docs/DESKTOP_APP_ROADMAP.md) | Future Windows desktop shell evaluation (WebView2/.NET vs Tauri) |
| [docs/WINDOWS_SERVICE_ROADMAP.md](docs/WINDOWS_SERVICE_ROADMAP.md) | Future Windows Service accounts, ACLs & DPAPI design |
| [docs/ENTERPRISE_ROADMAP.md](docs/ENTERPRISE_ROADMAP.md) | Local `v0.2` vs future multi-endpoint enterprise architecture |
| [docs/releases/v0.1.0.md](docs/releases/v0.1.0.md) | Release notes |
| [docs/releases/PUBLIC_RELEASE_CHECKLIST.md](docs/releases/PUBLIC_RELEASE_CHECKLIST.md) | Pre-publication checklist |
| [docs/reports/M8_VERIFICATION_REPORT.md](docs/reports/M8_VERIFICATION_REPORT.md) | Verification baseline, performance & security audit |

## Responsible Use

BlackSpyre is intended strictly for **authorized defensive security monitoring, detection engineering, education, and research** on endpoints you own or have explicit permission to monitor. Do not deploy or modify this software for unauthorized surveillance, offensive operations, malware development, or hack-back activity.

## License

Licensed under the **Apache License 2.0 (`Apache-2.0`)** — Copyright 2026 Ishaan Singh. See [LICENSE](LICENSE) for full terms.

Distributed on an **"AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND**, either express or implied.
