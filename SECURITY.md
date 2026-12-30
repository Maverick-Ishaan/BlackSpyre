# Security Policy

## Supported Versions

| Version | Status |
| --- | --- |
| `0.2.0-dev` | Active local productization branch |
| `0.1.x` | Supported (frozen MVP release baseline) |
| `< 0.1.0` | Unsupported |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue or publicly disclose exploitable security vulnerabilities before coordinated review.

Once hosted on GitHub, report suspected vulnerabilities privately using **GitHub Security Advisories** (**Security** tab → **Report a vulnerability**). Include:

- Affected version and component (Sensor, Core, API, UI, Rule Engine, Deception, Evidence, or Response Policy)
- Steps to reproduce using safe, benign local inputs
- Potential security impact and suggested mitigation, if known

No personal or private email address is published for this repository.

## Scope

In scope:
- Authentication, session, CSRF, CORS, CSP, and loopback-bind bypasses
- Arbitrary code execution, unsafe parsing (YAML/XML/Protobuf), or injection flaws
- Deception path-traversal / symlink / reparse-point escapes
- Tamper-evident evidence bundle or hash-chain verification bypasses
- Response policy, protected-target, approval-replay, or `CONTROLLED_AUTO` fail-closed bypasses
- Unaccounted telemetry loss or cross-origin (`LIVE` vs `LAB_REPLAY`) contamination

Out of scope:
- Missing enterprise/fleet features explicitly deferred to post-MVP (`SPEC.md` / `LIMITATIONS.md`)
- Absent optional Sysmon on hosts where the user has not installed Sysmon
- Findings requiring an already-compromised Administrator/SYSTEM account

## Current Security Posture

- **Defensive / Research Status:** BlackSpyre `v0.1.0` is a local-first defensive research and portfolio MVP, not a commercial EDR/XDR product.
- **No Warranty:** Provided "as is" without warranty of any kind under the [Apache License 2.0](LICENSE).
- **Response Safety Status:** Response execution is strictly **`SIMULATE_ONLY`** (`SimulationResponseExecutor`). `CONTROLLED_AUTO` and real host containment execution are disabled and fail closed.
- **Core Controls:**
  - Core, API, detection, correlation, risk, deception, incident, evidence, and response-simulation run unprivileged by default.
  - FastAPI (`127.0.0.1:8443`) and gRPC (`127.0.0.1:50051`) enforce loopback-only binding by default (`allow_non_loopback_bind: false`).
  - Sensor ↔ Core gRPC requires bearer authentication even on localhost.
  - Console REST + SSE require `HttpOnly; SameSite=Strict` cookies (+ `X-CSRF-Token` on mutations) or `Authorization: Bearer <token>`.
  - Local credentials use Windows DPAPI via `SecretStore`; ephemeral tokens are restricted to `dev`/`test`/demo modes.
  - Restrictive CSP, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cache-Control: no-store`, and exact-origin CORS.
  - React renders all telemetry, command lines, paths, and analyst notes as inert text (zero `dangerouslySetInnerHTML`, zero `localStorage` credentials).
  - XML rejects DTD/ENTITY; YAML uses `yaml.safe_load` with size caps and strict Pydantic `extra="forbid"`. Zero `eval()`, `exec()`, `pickle`, or `shell=True`.
  - Structured logs redact secret-like keys; evidence exports apply explicit `redaction-v1.0.0` (`x_redacted_fields`).

### Local Console Auth Bootstrap Threat Model (`v0.2.0`)

- **Separate Credentials:** `blackspyre_console_token` (`api.auth_token_key`) is strictly separate from `blackspyre_local_grpc_token` (`grpc.auth_token_key`). Both are cryptographically generated (`secrets.token_urlsafe(32)`) and stored via Windows DPAPI `SecretStore`. Config validation fails closed if both keys match.
- **No Long-Lived Secret in URLs or `localStorage`:** `blackspyre start` generates an ephemeral 256-bit one-time bootstrap code in memory, delivers it to the API subprocess via an anonymous `stdin` pipe (never argv, env, disk, or logs), and opens `http://127.0.0.1:<port>/#bootstrap=<code>`.
- **Fragment Isolation:** Placing the one-time code in the URL `#fragment` ensures it is never transmitted in HTTP GET lines, server access logs, or `Referer` headers. The SPA reads and immediately strips it via `history.replaceState` before sending `POST /api/v1/auth/bootstrap`.
- **Short TTL & Replay Protection:** Bootstrap codes expire after 60 seconds and are atomically consumed on first valid exchange under a lock; replays and expired codes fail with `401 Unauthorized` and are audited without recording the code.
- **Auth Remains Mandatory:** Localhost traffic is never exempt from authentication. Exchanging a valid bootstrap code issues the exact same `HttpOnly; SameSite=Strict` session cookie + `X-CSRF-Token` used by manual token login (`POST /api/v1/auth/login`).
- **Residual Risk (Same-User Local Attacker):** A malicious process already running as the same OS user could observe browser launch URLs or read DPAPI secrets under that user context. Separating Core/Sensor into dedicated service accounts is addressed in [docs/WINDOWS_SERVICE_ROADMAP.md](docs/WINDOWS_SERVICE_ROADMAP.md).

Never place real credentials, private keys, or sensitive personal data into deception directories, configs, or test fixtures.
