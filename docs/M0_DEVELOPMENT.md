# M0 Development & Verification Guide (Historical Bootstrap Reference)

> **Note:** This document captures the initial M0 foundation bootstrap workflow. For full `v0.1.0` setup, demo, and verification commands, see [../README.md](../README.md) and [../CONTRIBUTING.md](../CONTRIBUTING.md).

This document describes how to run, validate, and test **Milestone M0 — Engineering Foundation & Contracts**.

## Scope Boundaries

- **Included in M0:** Protobuf contracts (`telemetry.v1`, `control.v1`) + reproducible stub generation, immutable OCSF-aligned canonical event models, abstract repository ports, `SecretStore` port (Windows DPAPI + ephemeral dev/test provider), fail-closed YAML/Pydantic config loading with SHA-256 hashing, redacting structured JSON logging, read-only preflight checker, M0 role orchestrator, strict TS/Vite UI foundation shell, CI definition, and M0 automated tests.
- **Deferred to M1+:** Sysmon/WinEventLog/file-watcher ingestion, gRPC streaming, SQLite WAL persistence, detection rules, causal graph, correlation, dynamic risk, deception, incidents/evidence bundles, policy-gated response simulation, SSE, and the SOC Command Center UI.

## Python Setup

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev,windows]"
```

## Protobuf Code Generation

```powershell
python -m blackspyre.tools.codegen_proto
python -m blackspyre.tools.codegen_proto --check
```

Never hand-edit files under `src/blackspyre/contracts/proto/`.

## Preflight & Role Boundary Checks

```powershell
python -m blackspyre.tools.cli preflight
python -m blackspyre.tools.cli config-check
python -m blackspyre.tools.cli dev --dry-run
python -m blackspyre.tools.cli dev
```

`preflight` is strictly read-only and never elevates privileges or modifies OS settings.

## Frontend Workspace (`ui/`)

```powershell
npm --prefix ui install
npm --prefix ui run typecheck
npm --prefix ui run lint
npm --prefix ui run format:check
npm --prefix ui test
npm --prefix ui run build
```
