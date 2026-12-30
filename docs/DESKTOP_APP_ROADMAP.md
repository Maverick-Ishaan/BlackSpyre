# BlackSpyre Desktop App Roadmap

This document evaluates future native Windows desktop shell options for BlackSpyre after `v0.2.0` (`blackspyre start`). **No desktop shell is implemented in `v0.2.0`.**

## Architectural Requirements

Any future desktop shell MUST preserve existing BlackSpyre security boundaries:

1. **Reuse the existing React/TypeScript SOC Console** (`ui/dist`) — zero duplicate frontend codebases.
2. **Unprivileged desktop shell** — never run the UI/WebView elevated.
3. **No secrets exposed to browser JavaScript** — keep `blackspyre_console_token` and `blackspyre_local_grpc_token` inside `SecretStore` (DPAPI/service identity); authenticate WebView via the existing short-lived one-time bootstrap exchange into an `HttpOnly; SameSite=Strict` session cookie.
4. **Core and Sensor remain separate processes/services** — the desktop shell is a thin lifecycle/status/notification client, never a monolith embedding telemetry collectors or SQLite writers.
5. **Native lifecycle/status bridge** — typed IPC invoking `status`, `doctor`, `start`, `stop`, and `restart` (no arbitrary shell execution).
6. **Windows integration:** Start Menu shortcut, optional system tray icon (overall health + open console + pause/stop), toast notifications for high-severity incidents (with strict `LIVE` vs `LAB_REPLAY` tagging), explicit opt-in auto-start policy (default off for user-launched mode), and Authenticode-signed installer/update strategy.

## Option Evaluation

| Criterion | Tauri v2 (Rust + WebView2) | Native .NET 8 / WebView2 Shell | Electron (Chromium + Node.js) |
| --- | --- | --- | --- |
| **Frontend reuse** | Directly embeds `ui/dist` | Directly embeds `ui/dist` | Directly embeds `ui/dist` |
| **Installer / RAM footprint** | Very small (`~5–15 MB` shell, uses OS WebView2) | Small (`~15–40 MB` framework-dependent or self-contained) | Large (`~120–200 MB`, ships full Chromium + Node) |
| **Windows API / Service / Tray / Toast integration** | Good (crates/plugins) | **Best-in-class** (Win32, SCM, Event Log, DPAPI, toast APIs) | Fair (extra native addons) |
| **Security attack surface** | **Small** (capability-scoped IPC, Rust memory safety, no Node in shell) | **Small** (strong Windows ACL/CLR/signing story, no Node) | Larger (Node runtime + Chromium patch cadence) |
| **Synergy with future C#/.NET ETW Sensor** | Separate toolchain (Rust + .NET + Python + TS) | **Unified Windows native stack** (.NET + Python + TS) | Separate toolchain |
| **Cross-platform future** | Strong (macOS/Linux) | Windows-first | Strong |

## Recommendation

**Preferred Option: Native .NET 8 / WebView2 thin shell** *(with **Tauri v2** as a strong runner-up if cross-platform desktop builds become a priority).*

**Why:**
- BlackSpyre is explicitly **Windows-first**, and the planned native ETW sensor (post-MVP) is already C#/.NET — sharing one Windows-native toolchain minimizes maintenance and simplifies MSIX/WiX packaging, Authenticode signing, Windows Service Control Manager (SCM) control, DPAPI/credential boundaries, system tray, and toast notifications.
- Reuses the existing OS WebView2 evergreen runtime without bundling a second Chromium binary.
- Strictly unprivileged: talks to Core/API only over loopback HTTP/SSE + typed Windows Service / supervisor bridge.

**Not Recommended: Electron** — unless cross-platform pixel-identical Chromium isolation outweighs a `10×` binary footprint and expanded patch/Node attack surface.

## Signed Installer & Update Strategy

- Package via **WiX Toolset v4/v5 (MSI)** or **MSIX** with per-machine service registration and per-user desktop shortcut.
- Sign installer, launcher, and service binaries with EV/OV **Authenticode** certificates (SHA-256 timestamped).
- Defer automatic silent self-updating until a cryptographically signed manifest + rollback verifier exists (do NOT ship unsigned auto-updaters).
- Keep desktop shell decoupled from `LocalSupervisor`: in service mode, the shell simply queries the already-running services.
