# Security Policy

## Supported Versions

| Version | Status |
| --- | --- |
| `0.1.x` | Supported (MVP / research release candidate) |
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

Never place real credentials, private keys, or sensitive personal data into deception directories, configs, or test fixtures.
