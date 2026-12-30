# Changelog

All notable changes to BlackSpyre are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
