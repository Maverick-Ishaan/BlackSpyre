# Changelog

All notable changes to BlackSpyre are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - Unreleased

Desktop Experience & Human-Friendly Protection Center built over the same deterministic security engine, keeping `SPEC.md` and tag `v0.1.0` immutable.

### Added
- **Protection Center (Default Landing Experience):** Calm, accessible human-friendly surface (`Protection`, `Diagnostics`, `Settings`) answering *"Am I protected?"*, *"Has BlackSpyre found anything important?"*, and *"Do I need to do anything?"*, with persistent mode switcher preserving the full **`Advanced / SOC Console`**.
- **Deterministic Protection State Model (`src/blackspyre/core/protection/state.py`):** Computes `PROTECTED`, `LIMITED`, `ATTENTION`, `DEGRADED`, `ACTION_REQUIRED`, and `OFFLINE` from real `LIVE` telemetry, collector health, dropped events, open incidents/findings, DB health, and Sysmon availability (strictly isolated from `LAB_REPLAY`).
- **Simple-Explanation Model (Zero LLM):** Plain-language `user_summary`, `why_noticed`, `user_impact`, `user_action`, and calm severity mapping (`No action needed`, `Worth monitoring`, `Review recommended`, `Immediate attention recommended`) with *"What happened?"* drawer and **`View technical details →`** link to unchanged underlying evidence. Frozen v0.1 rule YAML hashes remain untouched.
- **Protection APIs:** Added `GET /api/v1/protection/summary`, `GET /api/v1/protection/diagnostics`, `GET/POST /api/v1/protection/settings`, and `GET/POST /api/v1/protection/watched-directories` (+ `/remove`) with CSRF, explicit confirmation, symlink/reparse-point rejection, and audit logging.
- **Future Protection Level Seams:** Added non-activatable `ASSISTED_PROTECTION` and `REAL_TIME_PROTECTION` roadmap seams labeled `COMING IN A FUTURE VALIDATED RELEASE` alongside active `MONITORING` / `SIMULATE_ONLY`.
- **Desktop Experience:** Added `blackspyre desktop` zero-SDK chromeless Edge app-window launcher (loopback-only, no `shell=True`, reuses `LocalSupervisor` & one-time `#bootstrap=` auth) plus thin unprivileged `.NET 8 / WebView2` shell scaffold (`desktop/BlackSpyre.Shell/`).
- **Calm Notification Filtering:** Deterministic deduplicated notification filter preventing telemetry floods, suppressing `LAB_REPLAY`, and excluding private command lines/paths.
- **Documentation:** Added `docs/V03_DESKTOP_AND_PROTECTION_PLAN.md` and `docs/REAL_TIME_PROTECTION_ROADMAP.md`.

## [0.2.0] - Unreleased

Productization & Local Deployment update preserving all `v0.1.0` privilege/process/security boundaries and keeping `SPEC.md` and tag `v0.1.0` immutable.

### Added
- **Single-Command Local Lifecycle (`LocalSupervisor`):** New `blackspyre start`, `blackspyre stop`, `blackspyre restart`, `blackspyre status [--json]`, `blackspyre doctor [sysmon] [--json]`, `blackspyre logs`, `blackspyre config show`, and `blackspyre config filesystem list|add`.
- **Privilege-Separated Orchestration:** Supervises separate Core, Sensor, and API subprocesses (explicit argv lists, `shell=False`) with ordered readiness probes, exact owned-PID tracking, graceful Windows `CTRL_BREAK_EVENT` / POSIX `SIGTERM` shutdown, SQLite WAL checkpoint on close, bounded crash handling (no restart loops), and concise human-readable startup UX (`--verbose` for raw logs, `--no-browser` supported).
- **First-Run Local Security Setup:** Automatically creates missing runtime directories and provisions distinct DPAPI-backed local secrets on first startup while reusing existing secrets and databases on subsequent starts.
- **Dedicated Console Secret & One-Time Browser Bootstrap:** Added `api.auth_token_key` defaulting to `blackspyre_console_token` (enforced distinct from `grpc.auth_token_key`). Added short-lived (60s), single-use, replay-protected `POST /api/v1/auth/bootstrap` delivered to the API via anonymous stdin pipe and launched via URL fragment (`/#bootstrap=<code>`), stripped immediately from browser history and exchanged for the existing `HttpOnly; SameSite=Strict` session cookie.
- **Sysmon & Filesystem Watch UX:** Improved degraded-state messaging (`NOT INSTALLED (optional)`) with `blackspyre doctor sysmon` and added safe validated filesystem watch inspection/addition blocking bare drives and OS system roots.
- **Post-v0.2 Roadmaps:** Added `docs/DESKTOP_APP_ROADMAP.md`, `docs/WINDOWS_SERVICE_ROADMAP.md`, `docs/ENTERPRISE_ROADMAP.md`, and `docs/MIGRATION_v0.1_to_v0.2.md`.
- **Verification:** Manually acceptance-tested single-command `blackspyre start` UX on Windows alongside automated lifecycle/bootstrap tests (`103 passed, 1 skipped` backend; `9 passed` frontend).

### Changed
- `blackspyre api` now defaults `--token-key` to `api.auth_token_key` (`blackspyre_console_token`) instead of reusing `grpc.auth_token_key`.
- `blackspyre setup-secrets` now provisions both distinct local credentials (`blackspyre_local_grpc_token` and `blackspyre_console_token`), reusing existing values unless `--rotate-grpc` or `--rotate-console` is specified.
- `blackspyre preflight` now checks `secrets.console_token` and verifies `config.secret_separation`.

## [0.1.0] - 2026-12-30

Initial public MVP / release-candidate baseline for BlackSpyre — a Windows-first, local-first adaptive cyber-defense platform.

### Added
- **Engineering Foundation & Contracts:** Versioned Protobuf contracts (`telemetry.v1`, `control.v1`) with reproducible codegen, immutable OCSF-aligned canonical event models, abstract storage/secret/clock ports, Windows DPAPI `SecretStore` (plus explicit ephemeral dev/test provider), fail-closed YAML/Pydantic config loading with SHA-256 hashing, redacting structured JSON logging, and read-only `blackspyre preflight` / `config-check` CLI.
- **Windows Telemetry Pipeline:** Native Windows Event Log collector (`win32evtlog`), scoped `ReadDirectoryChangesW` filesystem watcher, optional Sysmon XML adapter (gracefully degrading when absent), crash-safe ACK-gated `DurableSpool` with bounded capacity and explicit overflow/priority accounting, authenticated localhost gRPC/Protobuf transport with exponential backoff + jitter, deduplication, and SQLite WAL single-writer persistence.
- **Deterministic Detection Engine:** Declarative YAML Rule IR compiler and evaluator (`10` active atomic rules covering Windows Event Log, filesystem, Sysmon, and deception), bounded operators, fail-closed rule validation/auditing, offline MITRE ATT&CK references, and structured `WHY` explanations.
- **Causal Graph, Correlation & Dynamic Risk:** Typed bounded in-memory causal graph with SQLite persistence, deterministic restart rebuild, TTL/capacity eviction, honest attribution (`UNKNOWN_NO_PROCESS_CONTEXT` when source lacks process identity), `5` bounded temporal/graph correlation rules strictly isolated by `(origin_mode, endpoint_id)`, and an immutable `RiskEvidenceDelta` ledger supporting exponential decay, duplicate suppression, diminishing returns, diversity bonuses, and cycle-safe propagation.
- **SOC Command Center:** Loopback-only FastAPI `/api/v1` backend with `HttpOnly; SameSite=Strict` cookie + CSRF + Bearer auth, restrictive CSP/CORS/security headers, monotonic cursor SSE hub with `Last-Event-ID` replay and explicit `resync_required`, OpenAPI-generated TypeScript schema client, and React 19 + TypeScript + Vite console featuring a lazy-loaded Cytoscape.js causal attack graph (`-59%` initial bundle size).
- **Benign Deception Layer:** Managed synthetic canary files and directories (`CANARY_FILE`, `CANARY_DIRECTORY`) with strict managed-root/reparse-point safety guards, zero usable credentials, bounded self-action suppression, telemetry-pipeline integration, SHA-256 health checks, and ownership-verified teardown.
- **Incidents & Tamper-Evident Evidence:** Deterministic incident promotion/grouping policy, validated state machine (`NEW`, `TRIAGING`, `INVESTIGATING`, `CONTAINED_SIMULATED`, `RESOLVED`, `REOPENED`), append-only transitions/dispositions/notes, hot-graph subgraph pinning, SHA-256 hash-chained audit history, `redaction-v1.0.0` export minimization, and standalone DB-free bundle verifier (`blackspyre evidence verify`).
- **Policy-Gated Defensive Response Simulation:** Allowlisted 6-action taxonomy locked to `SIMULATE_ONLY` (`SimulationResponseExecutor`), fail-closed rejection of `CONTROLLED_AUTO`, protected-target denials, no risk-alone authorization, single-use TTL digest-bound approvals, rate limits/cooldowns, and persisted circuit breaker.
- **Verification Harness & Portfolio Demo:** Three-tier verification harness (unit/contract/golden, benign Windows E2E simulations, resilience/adversarial suite), benign Windows false-positive baseline, 30-minute dual-process bounded soak validation, and one-command isolated demo (`blackspyre demo --port 8443`).

### Safety & Limitations
- Response execution is strictly **`SIMULATE_ONLY`** — no real host containment is performed.
- No LLM/AI participates in detection, correlation, scoring, authorization, or enforcement.
- Single-endpoint, loopback-only (`127.0.0.1`) MVP. Multi-endpoint management, mTLS fleet transport, native C#/.NET ETW sensor, advisory AI analyst, and hardened privileged response executor remain post-MVP roadmap items.
- Evidence bundles are **tamper-evident** via SHA-256 hash chaining, not asymmetrically signed or legally certified.
