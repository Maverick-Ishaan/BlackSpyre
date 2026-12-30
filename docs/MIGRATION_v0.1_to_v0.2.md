# Migrating from BlackSpyre v0.1.0 to v0.2.0

`v0.2.0` is fully compatible with existing `v0.1.0` SQLite databases, durable sensor spools, and DPAPI secret stores. Tag `v0.1.0` and `SPEC.md` remain unchanged.

## What Changed for Local Users

### Before (v0.1.0 — 3 Terminals + Manual Token Setup)
1. `blackspyre preflight`
2. `blackspyre setup-secrets`
3. Terminal 1: `blackspyre core`
4. Terminal 2: `blackspyre sensor`
5. Terminal 3: `blackspyre api --token-key <manual-console-key>`
6. Manually create a dedicated console secret in DPAPI
7. Manually open `http://127.0.0.1:8443` and paste token
8. Manually stop all three terminals

### After (v0.2.0 — Single Command)
```powershell
blackspyre start
```

`blackspyre start` automatically:
1. Validates configuration and runs preflight checks
2. Reuses your existing `runtime/core/data/blackspyre.db` and existing DPAPI secrets (provisions missing ones on first run)
3. Starts separate Core, Sensor, and API subprocesses
4. Verifies gRPC readiness, Sensor heartbeat, and API `/api/v1/health`
5. Opens the SOC Console via a short-lived one-time `#bootstrap=` exchange (no long-lived secret in URL or `localStorage`)
6. Coordinates clean shutdown on `Ctrl+C` or `blackspyre stop`

## Credential Changes

- `core.yaml` now explicitly sets:
  - `api.auth_token_key: "blackspyre_console_token"`
  - `grpc.auth_token_key: "blackspyre_local_grpc_token"`
- `blackspyre api` now defaults to `blackspyre_console_token` (no longer reuses `blackspyre_local_grpc_token`).
- Config validation rejects identical values for `api.auth_token_key` and `grpc.auth_token_key`.
- Existing secrets stored under those names are **reused automatically** — nothing is rotated or overwritten unless you explicitly pass `--rotate-grpc` or `--rotate-console` to `blackspyre setup-secrets`.

## Existing Custom `core.yaml`

If you maintain a custom copy of `core.yaml`, ensure `api.auth_token_key` is either omitted (defaults to `"blackspyre_console_token"`) or set to a logical key distinct from `grpc.auth_token_key`.

## Advanced Manual Startup (Still Supported for Debugging)

You can still run each role manually in separate terminals:
```powershell
blackspyre core --config config/default/core.yaml
blackspyre sensor --config config/default/sensor.yaml
blackspyre api --config config/default/core.yaml
```

## Verification Note

The `v0.2.0` single-command Windows startup experience (`.\.venv\Scripts\blackspyre.exe start`) has been manually acceptance-tested and verified on Windows alongside automated lifecycle, bootstrap-auth, and regression tests (`103 passed, 1 skipped` backend; `9 passed` frontend).
