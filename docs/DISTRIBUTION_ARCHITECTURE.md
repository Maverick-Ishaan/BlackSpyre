# BlackSpyre Windows Distribution Architecture

This document records the Phase 1 distribution architecture decisions for turning BlackSpyre into a standalone Windows 10/11 x64 application requiring **zero** system Python, Node.js, npm, Git, `.NET SDK`, Visual Studio, PowerShell commands, or manual tokens on the end user's machine.

## 1. Python Runtime Packaging Evaluation

| Option | Pros | Cons | Verdict |
| --- | --- | --- | --- |
| **A. PyInstaller** | Single-file appearance | Frequent Defender/AV false positives; opaque `_MEI*` temp extraction; fragile `pywin32`/`grpcio`/`pydantic`/`uvicorn` hidden imports; harder SBOM auditing | Not selected |
| **B. Nuitka** | Compiled native binary | Slow builds; C compiler toolchain dependency; fragile dynamic imports (`uvicorn`, `pywin32`, `protobuf`); harder troubleshooting | Not selected |
| **C. Private CPython 3.12 Runtime + Installed Runtime Packages** | **100% deterministic**, zero opaque bootloader, low AV false-positive risk, native `pywin32`/`grpcio`/`fastapi`/`sqlite3` reliability, fast startup (no temp extraction), transparent SBOM & SHA-256 manifest, Authenticode-signable EXEs/DLLs | Larger file count (mitigated by installer compression) | **SELECTED** |

## 2. Preserved Multi-Process Architecture

Packaging does **not** collapse Core, Sensor, and API into the .NET shell:

- `BlackSpyre.exe` (unprivileged `asInvoker` .NET 8 + WebView2 shell)
  - invokes `python\python.exe -m blackspyre.tools.cli start --data-dir %LOCALAPPDATA%\BlackSpyre --no-browser --bootstrap-stdout`
  - **Core** (`python\python.exe -m blackspyre.tools.cli core`) — unprivileged ingestion, gRPC (`127.0.0.1:50051`), detection, graph, correlation, risk, SQLite WAL
  - **Sensor** (`python\python.exe -m blackspyre.tools.cli sensor`) — minimal telemetry ACLs, durable ACK-gated disk spool, authenticated gRPC client
  - **API** (`python\python.exe -m blackspyre.tools.cli api`) — loopback-only FastAPI `/api/v1` + SSE + static `ui/dist` (`127.0.0.1:8443`)

## 3. .NET Native Shell Packaging

- **Development builds:** Framework-dependent `win-x64` (`~1.97 MB`).
- **Portable external test & Installer:** **Self-contained .NET 8 `win-x64`** (`--self-contained true`) so end users do **not** need to install the .NET 8 Desktop Runtime manually.
- Tradeoff: Larger disk footprint (~150 MB extra before compression) in exchange for zero runtime prerequisite and deterministic tested framework versions.

## 4. WebView2 Runtime Strategy

- **Selected:** **Microsoft Edge WebView2 Evergreen Runtime detection**.
- Rationale: Pre-installed on Windows 11 and modern updated Windows 10 systems; receives Microsoft OS security patches automatically without shipping a second Chromium binary inside BlackSpyre.
- Safety: BlackSpyre **never** silently downloads arbitrary binaries at runtime. If WebView2 is absent, `BlackSpyre.exe` shows a calm message directing the user to Microsoft's official Evergreen Runtime.

## 5. Immutable Binaries vs Mutable User Data Layout

```text
<InstallOrPortableDir>\                 # READ-ONLY binaries & safe defaults
  BlackSpyre.exe                        # Self-contained .NET 8 + WebView2 shell
  assets\blackspyre.ico
  python\                               # Private CPython 3.12 + runtime-only packages
  config\{default,rules,sysmon}\        # Read-only default YAML configs & rules (NO secrets!)
  ui\dist\                              # Compiled static React assets (NO Node.js!)
  licenses\{LICENSE,THIRD_PARTY_NOTICES.md,sbom.cyclonedx.json}
  manifest.sha256.json

%LOCALAPPDATA%\BlackSpyre\              # MUTABLE per-user runtime data
  config\                               # Materialized writable core.yaml / sensor.yaml
  core\{data,evidence_exports,deception,logs,secrets}\
  sensor\{spool,logs,secrets}\
  runtime\supervisor\{state.json,logs\}
  WebView2\                             # Isolated WebView2 user-data profile
```

Future enterprise Windows Service deployments shift mutable state to `%PROGRAMDATA%\BlackSpyre\` with per-service NTFS ACLs (see [WINDOWS_SERVICE_ROADMAP.md](WINDOWS_SERVICE_ROADMAP.md)).

## 6. First-Run Flow (Fresh Machine)

1. `BlackSpyre.exe` checks loopback API health; if not running, launches owned `LocalSupervisor`.
2. `materialize_packaged_config()` creates `%LOCALAPPDATA%\BlackSpyre\` dirs and writes safe absolute-path `core.yaml`/`sensor.yaml` (preserving existing customized files on subsequent runs).
3. `LocalSupervisor` initializes SQLite DB and generates distinct DPAPI secrets (`blackspyre_local_grpc_token`, `blackspyre_console_token`) — **zero secrets ship in the package**.
4. Starts Core → Sensor → API in order, verifying readiness.
5. Delivers ephemeral 60s single-use `#bootstrap=` URL over anonymous stdout pipe into WebView2.
6. Opens calm **Protection Center** (`MONITORING` / `SIMULATE_ONLY`).

## 7. Node.js / Frontend Policy

Node.js and npm are **build-time only**. Only compiled static HTML/JS/CSS under `ui/dist/` ship in the package.
