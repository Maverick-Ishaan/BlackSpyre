# BlackSpyre Local Threat Model

| Component Compromised | Attacker Capability | Mitigations Preventing Escalation |
| --- | --- | --- |
| **Browser / Console JS** | Attempt XSS via telemetry strings, CSRF, path injection, arbitrary command execution | Strict CSP (`script-src 'self'`), inert text rendering, `HttpOnly SameSite=Strict` cookie, `X-CSRF-Token` on mutations, server-side allowlists (no arbitrary replay/export/deception paths), zero credentials exposed to JS. |
| **FastAPI / API Process** | Read analytical DB, attempt mutations or non-loopback bind | Runs unprivileged, `127.0.0.1` loopback enforced, constant-time token comparison, strict DTOs (`extra="forbid"`), zero shell/containment primitives, `CONTROLLED_AUTO` fails closed. |
| **Analytical Core** | Corrupt rules, poison detections, tamper audit history | Invalid rules fail closed without crashing pipeline; rules are pure data (no `eval`/`exec`/imports); immutable events; SHA-256 hash-chained incident audit records detect tampering; Core holds zero admin/SYSTEM privileges. |
| **Sensor Process** | Flood Core, inject malformed frames, spoof origin, lose telemetry on crash | Bounded gRPC message limits, mandatory bearer auth, strict normalizer validation (XML DTD/ENTITY blocked), `DurableSpool` ACK-gated crash-safe replay with explicit overflow accounting. |
| **Deception Directory** | Tamper, symlink/reparse escape, swap file type, overwrite user files | Managed-root allowlist validation, rejects bare drives/system dirs/Users root/exe/macro/reserved Win32 names, checks `is_symlink()` + `FILE_ATTRIBUTE_REPARSE_POINT`, `O_CREAT \| O_EXCL` writes, ownership verification before teardown. |
| **Future Response Executor (M12)** | Unauthorized or destructive host action | Separate future process boundary (`ResponseExecutor` ABC); M7 implements `SimulationResponseExecutor` only. Protected-target checks, single-use TTL digest-bound approvals, rate limits, cooldowns, and circuit breaker fail closed. |
