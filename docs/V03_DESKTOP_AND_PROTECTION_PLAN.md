# BlackSpyre v0.3.0 — Desktop Experience & Protection Center Plan

This document defines the architecture, information architecture, security boundaries, lifecycle integration, and testing plan for **BlackSpyre v0.3.0** before broad implementation.

> **Baseline:** Public `v0.1.0` (immutable tag), `v0.2.0` development baseline `d62e32b464e32681b04bfe70c973453b1d3c87fe` (green CI, manually verified `blackspyre start`). `SPEC.md` remains frozen.

---

## 1. Desktop-Shell Technology Evaluation

All candidates **reuse the existing React 19 / TypeScript / Vite frontend (`ui/dist`)** — no duplicate frontend or rewrite is permitted.

| Criterion | Option A: Tauri 2 (Rust + WebView2) | Option B: Thin .NET 8/10 + WebView2 Shell | Option C: Electron (Chromium + Node.js) |
| --- | --- | --- | --- |
| **Reuse existing React UI** | Yes (`ui/dist`) | Yes (`ui/dist`) | Yes (`ui/dist`) |
| **Binary / memory footprint** | Very small (`~5–15 MB`, OS WebView2) | Small (`~15–40 MB`, OS WebView2) | Large (`~120–200 MB`, bundled Chromium + Node) |
| **Windows native integration** (SCM, tray, toast, DPAPI, ACLs, Authenticode) | Good (via Rust crates) | **Best-in-class** (first-party Win32, SCM, WinRT toasts, DPAPI) | Fair (native addon maintenance) |
| **Security attack surface** | Small (no Node runtime) | **Small** (no Node runtime, strong Windows signing/ACL story) | Largest (Node + bundled Chromium CVE surface) |
| **Toolchain synergy with future C#/.NET ETW Sensor** | Adds a 4th language (Rust) | **Unified Windows native stack** (C#/.NET + Python + TS) | Separate JS/C++ stack |
| **Cross-platform future** | Strong | Windows-first | Strong |
| **Local dev machine readiness** | `rustc`/`cargo` NOT installed | `.NET Runtimes 6/8/9/10` installed (**no `.NET SDK` installed yet**); Edge app-window available immediately | `node`/`npm` installed (but poor footprint/security tradeoff) |

### Recommendation

**Select Option B: Thin Native .NET 8/10 + WebView2 Desktop Shell**, consistent with [DESKTOP_APP_ROADMAP.md](DESKTOP_APP_ROADMAP.md).

**Pragmatic v0.3 Delivery (No Unnecessary Toolchain Bloat):**
- Do **not** switch to Electron solely because Node is installed.
- Do **not** silently install a `.NET SDK` or Rust toolchain.
- Ship **two complementary desktop layers** in v0.3:
  1. **Immediate zero-SDK Windows desktop mode (`blackspyre desktop`)**: invokes the existing v0.2 `LocalSupervisor` and opens the React Protection Center in a dedicated chromeless **Microsoft Edge app window** (`msedge.exe --app=<bootstrap-url>`) when present, with safe fallback to the OS default browser. Zero `shell=True`, zero admin rights, zero PowerShell required via shortcut.
  2. **Compiled native shell scaffold (`desktop/BlackSpyre.Shell/`)**: complete thin `.NET 8/10 + WebView2` WinForms host (window lifecycle, system tray menu, notification filter, narrow typed lifecycle bridge to `blackspyre status/stop/doctor`) ready to build with `dotnet build` once a `.NET SDK` is installed.

---

## 2. Dual-Mode Information Architecture

Both modes sit over the **same deterministic Python security engine and FastAPI `/api/v1` backend**:

1. **Protection Center (Default Landing Mode)** — calm, non-technical experience answering:
   - *Am I protected?*
   - *Has BlackSpyre found anything important?*
   - *Do I need to do anything?*
   - Surfaces: **Protection** (default home), **Diagnostics**, **Settings & Protected Locations**, plus **First-Run Welcome** overlay.
2. **Advanced / SOC Console** — existing analyst workspace completely preserved (`Overview`, `Live Activity`, `Findings`, `Correlations`, `Entities`, `Investigation` graph, `Deception`, `Incidents`, `Response Center`, `Detection Rules`, `Sensors`, `Evidence`, `Audit`, `Settings`).
3. **Mode Switcher:** Clear persistent header toggle between `Protection` and `Advanced / SOC Console`.

---

## 3. Deterministic Protection-State Model

Implemented server-side in `src/blackspyre/core/protection/state.py` — **never** fakes `PROTECTED` merely because the process is up.

| State | Symbol | Deterministic Trigger Conditions (Priority Order) |
| --- | --- | --- |
| `OFFLINE` | `○` | Core DB unreadable/unhealthy OR no Core/API runtime state |
| `ACTION_REQUIRED` | `!` | Open `LIVE` incident at `HIGH`/`CRITICAL` severity (not `RESOLVED`) OR unreviewed `CRITICAL` `LIVE` finding |
| `DEGRADED` | `▲` | Sensor heartbeat missing/stale (`> 3×` interval + grace) OR core collector `FAILED` |
| `ATTENTION` | `●` | Dropped events `> 0` OR unreviewed `HIGH` `LIVE` finding OR open non-critical `LIVE` incident |
| `LIMITED` | `◐` | Core + Sensor + telemetry healthy, but optional Sysmon is absent/inaccessible (or filesystem watch has zero configured locations) — headline: *"Your device is protected with limited visibility"* |
| `PROTECTED` | `✓` | Core + Sensor + fresh telemetry + all collectors healthy + Sysmon healthy + zero dropped events + no open serious `LIVE` incidents/findings |

**Strict origin isolation:** Only `LIVE` telemetry/findings/incidents affect the device's real `ProtectionState`! `LAB_REPLAY` records are explicitly tagged and never falsely alarm a normal user into `ACTION_REQUIRED`.

---

## 4. Real-Time Protection Status & Future Levels

The UI explicitly distinguishes:
- **Real-time monitoring:** `ACTIVE` / `LIMITED` / `OFFLINE`
- **Real-time detection:** `ACTIVE` / `OFFLINE`
- **Behavioral correlation:** `ACTIVE` / `OFFLINE`
- **Automatic prevention / containment:** `NOT ENABLED` (`SIMULATE_ONLY` in v0.3 — never implied to block threats)

Domain seam (`ProtectionLevel`):
- `MONITORING` — **operational** in v0.3
- `ASSISTED_PROTECTION` — **non-activatable** (`COMING IN A FUTURE VALIDATED RELEASE`)
- `REAL_TIME_PROTECTION` — **non-activatable** (`COMING IN A FUTURE VALIDATED RELEASE`)

---

## 5. Simple-Explanation Model (Zero LLM)

Implemented in `src/blackspyre/core/protection/explanations.py` without modifying frozen v0.1 atomic rule YAML files (preserving deterministic `rule_hash` values):

```text
SimpleExplanation:
  activity_id: str
  source_kind: "finding" | "correlation" | "incident" | "event"
  source_id: str
  user_summary: str               # Plain English: what happened?
  why_noticed: str                # Why did BlackSpyre notice it?
  user_impact: str                # Is this dangerous?
  user_action: str                # What should I do?
  user_severity: "no_action" | "worth_monitoring" | "review_recommended" | "immediate_attention"
  user_severity_label: str        # e.g., "No action needed"
  when_utc: str
  origin_mode: "LIVE" | "LAB_REPLAY" | "SIMULATION"
  technical_details_available: bool
```

**Wording rules:**
- `INFORMATIONAL` → `No action needed`
- `LOW` / `ELEVATED` / `MEDIUM` → `Worth monitoring`
- `HIGH` → `Review recommended`
- `CRITICAL` → `Immediate attention recommended`
- Never uses alarmist words (`Virus`, `Hacker`, `Attack`, `Malware`) unless evidence explicitly supports that statement.
- Never hides, alters, or deletes underlying technical evidence — **"View technical details →"** opens the exact existing Finding `WHY`, Correlation `WHY`, or Incident view.

---

## 6. Lifecycle, Auth & Native Boundary

- **Unprivileged desktop shell:** Never elevates, never requests Administrator, never absorbs Sensor ACLs or future response-executor privileges.
- **Separate processes preserved:** `Core`, `Sensor`, and `API` remain separate OS subprocesses managed by `v0.2` `LocalSupervisor`.
- **Auth reused unchanged:** One-time 60s `#bootstrap=<code>` URL-fragment exchange delivered via anonymous stdin pipe into an `HttpOnly; SameSite=Strict` cookie + `X-CSRF-Token`. Zero manual token, zero long-lived secret in URL, zero `localStorage` credentials.
- **Background close behavior (v0.3 honest model):**
  - *Window close in `blackspyre desktop` (Edge app mode):* Closing the launcher/console cleanly triggers `LocalSupervisor` coordinated shutdown (never silently claims Windows Services exist).
  - *Window close in `.NET/WebView2` tray shell:* Minimizes to system tray keeping `LocalSupervisor` active; explicit tray **`Exit BlackSpyre`** prompts/performs coordinated shutdown of owned child processes. Once Windows Services arrive (see [WINDOWS_SERVICE_ROADMAP.md](WINDOWS_SERVICE_ROADMAP.md)), **`Exit console`** will leave services running.

---

## 7. System Tray & Windows Notifications

- **Tray menu (`.NET/WebView2` shell scaffold):**
  - `Protection status: <state>` (disabled status line)
  - `Open BlackSpyre`
  - `Run diagnostics`
  - `Exit console` (clearly notes whether local processes stop in v0.3)
- **Notification filtering (`src/blackspyre/core/protection/notifications.py`):**
  - Deterministic, deduplicated, rate-limited notification queue.
  - Only meaningful events: `ACTION_REQUIRED`, serious `LIVE` incident, `DEGRADED` sensor/collector, single-per-session `LIMITED` Sysmon visibility notice.
  - **Never** notifies per telemetry event.
  - **Never** includes private command lines, raw file paths, or secrets in notification previews.
  - **Never** notifies on `LAB_REPLAY` events.

---

## 8. Installer & Upgrade Plan

Full signed installer (`BlackSpyreSetup.exe` via WiX/MSIX) is deferred to the compiled shell milestone (see [DESKTOP_APP_ROADMAP.md](DESKTOP_APP_ROADMAP.md)):
- Install application files and runtime binaries (never bundle secrets or Sysmon).
- Create runtime directories with least-privilege ACLs.
- Provision per-install DPAPI secrets on first start.
- Register Start Menu shortcut + Uninstall entry.
- Upgrade safely while preserving existing SQLite DB, spools, and audit history.
- No unsigned auto-updater.

---

## 9. Testing Strategy

1. Unit tests: deterministic `ProtectionState` rules (all 6 states), simple-explanation wording & no alarmist language, `LIVE` vs `LAB_REPLAY` isolation, notification deduplication & flood prevention, future protection levels non-activatable, safe settings validation, filesystem watch reparse-point & system-root guards.
2. Integration tests: `/api/v1/protection/summary`, `/api/v1/protection/diagnostics`, `/api/v1/protection/settings`, `/api/v1/protection/watched-directories`, auth/CSRF enforcement, bootstrap single-use/replay rejection, desktop launcher argv safety (`no shell=True`).
3. Frontend tests (Vitest SSR): `ProtectionCenterView` calm states, `What happened?` drawer, `View technical details` linkage, non-color-only badges, accessibility landmarks/labels, `Advanced / SOC Console` navigation, future protection level labels.
4. Full regression suite + static checks (`ruff`, `mypy`, `tsc`, `eslint`, `prettier`, `build`, OpenAPI & Protobuf checks).
