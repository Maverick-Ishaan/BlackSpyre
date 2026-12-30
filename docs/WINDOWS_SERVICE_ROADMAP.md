# BlackSpyre Windows Service Architecture Roadmap

This document defines the seam between the `v0.2.0` single-user `LocalSupervisor` and a future production Windows Service deployment. **`LocalSupervisor` is a local developer/desktop convenience layer, not a permanent enterprise architectural dependency.**

## Target Service Topology

| Component | Service Name (Proposed) | Responsibility | Privilege Model |
| --- | --- | --- | --- |
| **BlackSpyre Sensor Service** | `BlackSpyreSensor` | Event Log, scoped FS watch, optional Sysmon / future ETW, durable ACK-gated spool, authenticated gRPC client | Dedicated low-privilege virtual service account (`NT SERVICE\BlackSpyreSensor`) with membership in `Event Log Readers` only |
| **BlackSpyre Core Service** | `BlackSpyreCore` | Authenticated gRPC ingest, SQLite WAL single-writer, detection, causal graph, correlation, risk ledger, deception resolver, incident/evidence, `SIMULATE_ONLY` response policy | Dedicated unprivileged virtual service account (`NT SERVICE\BlackSpyreCore`) with no Event Log admin rights |
| **BlackSpyre API / Console Host** | Hosted with `BlackSpyreCore` *(or separate `BlackSpyreApi`)* | Loopback-only FastAPI `/api/v1` + SSE + static React UI (`ui/dist`) | Shares unprivileged Core trust boundary (read/write only via API/repository seams) — or separate service if strict network-exposure isolation is desired |
| **BlackSpyre Desktop Console** | User-session app (NOT a service) | Thin WebView2 shell / browser launching against `127.0.0.1` | Standard logged-in user (unprivileged) |
| **Future Response Executor** | *Not implemented* | Separate hardened privileged boundary (deferred post-MVP) | Isolated minimal-verb IPC, never merged into Core/API/UI |

> **Justifying API co-hosting vs separation:** For a single-endpoint local service, hosting API inside `BlackSpyreCore` avoids cross-process SQLite WAL write-lock contention and removes an extra service identity while keeping the **Sensor** (host telemetry access) and **UI** (untrusted browser JS) cleanly isolated. If enterprise deployments expose a remote API or require independent restarts/WAF isolation, keep API as a separate unprivileged service.

## Filesystem Layout & ACLs

```text
%ProgramData%\BlackSpyre\
  config\       SYSTEM:F, Administrators:F, BlackSpyreCore:R, BlackSpyreSensor:R
  core\data\    SYSTEM:F, Administrators:F, BlackSpyreCore:M   (no Sensor write, no Users write)
  core\secrets\ SYSTEM:F, Administrators:F, BlackSpyreCore:M   (machine-scoped / service-scoped DPAPI)
  core\logs\    SYSTEM:F, Administrators:F, BlackSpyreCore:M
  sensor\spool\ SYSTEM:F, Administrators:F, BlackSpyreSensor:M (no Core write)
  sensor\secrets\ SYSTEM:F, Administrators:F, BlackSpyreSensor:M
  sensor\logs\  SYSTEM:F, Administrators:F, BlackSpyreSensor:M
```

Users receive **no direct write access** to `%ProgramData%\BlackSpyre\` databases, configs, spools, or secrets.

## Startup Order & Recovery

1. **Dependencies:** `BlackSpyreSensor` does **not** require a hard SCM dependency on `BlackSpyreCore` because `DurableSpool` buffers events cleanly across Core restarts.
2. **Startup type:** `Automatic (Delayed Start)` for both services reduces boot-time contention.
3. **Recovery policy (`sc failure`):**
   - First failure: restart after `5 s`
   - Second failure: restart after `30 s`
   - Subsequent failures: stop and log critical Event Log error (no infinite crash loops)
   - Reset failure count after `24 h` of healthy uptime
4. **Graceful stop:** Services handle `SERVICE_CONTROL_STOP` by executing the exact same shutdown sequence implemented in `v0.2.0`: stop accepting new API requests → flush/close Sensor spool → stop gRPC → drain SQLite writer → `PRAGMA wal_checkpoint(PASSIVE)`.

## DPAPI & Service Identity Implications

- In `v0.2.0`, DPAPI protects secrets under the **interactive Windows user profile**.
- Windows Services running as `NT SERVICE\*` do **not** share the user's DPAPI master key.
- Therefore, service deployment requires either:
  - Per-service DPAPI scope generated during install/first start under each service account (preferred for independent gRPC/console key material), OR
  - Machine-scoped DPAPI (`CRYPTPROTECT_LOCAL_MACHINE`) **strictly paired with restrictive NTFS ACLs** (weaker isolation between local admins/services than per-service user scope).
- Note: Interactive console bootstrap in service mode cannot rely on a user-session supervisor spawning the API with a stdin pipe; it should use a named-pipe / Windows-authenticated local broker verifying caller SID against an authorized analyst group before minting a short-lived one-time session bootstrap code.

## Logging, Install, Upgrade & Uninstall

- **Logging:** Structured redacted JSONL under `%ProgramData%\BlackSpyre\*\logs\` with size-based rotation + Windows Application Event Log entries for lifecycle errors (start, stop, crash, failed integrity).
- **Installer ownership:** Signed MSI/WiX creates directories, applies strict NTFS ACLs, registers virtual service accounts, creates firewall rules (none needed for loopback-only), and provisions separate initial secrets.
- **Upgrades:** Stop Sensor → stop Core → backup SQLite DB → apply schema migrations idempotently on first start → restart Core → restart Sensor → preserve existing DB, secrets, and audit history.
- **Uninstall:** Stop & remove services cleanly; prompt user whether to retain or purge `%ProgramData%\BlackSpyre\` forensic data, evidence exports, and logs. Never silently delete audit records in enterprise mode.
