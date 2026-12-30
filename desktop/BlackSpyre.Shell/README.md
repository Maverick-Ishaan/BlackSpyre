# BlackSpyre Desktop Shell (.NET 8 / WebView2 Scaffold)

Thin, strictly **unprivileged** (`asInvoker`) Windows desktop shell hosting the existing React 19 Protection Center & Advanced / SOC Console (`ui/dist` served from `127.0.0.1:8443`).

## Security Properties

- Reuses `ui/dist` — zero duplicate frontend.
- `app.manifest` enforces `requestedExecutionLevel level="asInvoker"` (never requests Administrator).
- Never absorbs Sensor ACLs, DPAPI secrets, or response-executor privileges.
- `ProcessStartInfo` uses `UseShellExecute = false` with an explicit allowlisted subcommand (`doctor`, `status`, `stop`).
- Loopback-only `--url` validation (`http://127.0.0.1:*` / `http://localhost:*`).
- System tray close-to-tray behavior with explicit confirmation explaining v0.3 local process shutdown semantics.

## Build Prerequisites

On the current development machine, `.NET Runtimes 6/8/9/10` are installed without a `.NET SDK`. Once the `.NET 8+ SDK` is installed:

```powershell
dotnet build desktop\BlackSpyre.Shell\BlackSpyre.Shell.csproj -c Release
```

Until then, use the immediate zero-SDK Windows desktop app-window launcher:

```powershell
.\.venv\Scripts\blackspyre.exe desktop
```
