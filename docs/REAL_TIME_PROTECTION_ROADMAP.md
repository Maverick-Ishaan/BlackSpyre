# BlackSpyre Real-Time Protection Roadmap

**Current status in `v0.3.0`: Stage 0 only (`MONITORING` / `SIMULATE_ONLY`).**
No real process termination, firewall changes, endpoint isolation, file quarantine, registry modification, or automatic containment exist in `v0.3.0`.

> Philosophy: *Observe aggressively. Respond conservatively.*

---

## Staged Progression

| Stage | Name | Status | Capabilities | Human Gate |
| --- | --- | --- | --- | --- |
| **Stage 0** | Monitoring & Detection | **Active (`v0.3.0`)** | Local telemetry, atomic detection, causal correlation, risk ledger, deception, incidents, tamper-evident evidence | Fully observational; zero host mutation |
| **Stage 1** | Advisory Recommendations | **Simulated (`v0.3.0`)** | Deterministic policy evaluation, allowlisted 6-action taxonomy, `SIMULATE_ONLY` execution records | Zero host mutation |
| **Stage 2** | Approval-Required Low-Risk Real Actions | *Future* | Narrow reversible actions (e.g., temporary single-file quarantine in managed vault) via separate privileged executor | Mandatory explicit single-use analyst approval + TTL + digest binding |
| **Stage 3** | Validated Automatic Allowlisted Reversible Actions | *Future* | Opt-in automatic execution strictly for thoroughly baselined, reversible, low-blast-radius rules | Off by default; reversible with one-click rollback |
| **Stage 4** | Broader Controlled Protection | *Future (long-term)* | Expanded containment only after extensive multi-environment safety, false-positive, and red-team validation | Enterprise policy + dual-control governance |

---

## Mandatory Engineering & Safety Requirements Before Stage 2+

No real containment action may be enabled until **every** requirement below is implemented and verified:

1. **Separate Privileged Executor:** Isolated minimal-verb OS service (never inside Sensor, Core, API, or Desktop UI).
2. **Signed / Authenticated Command Contract:** Versioned Protobuf (`blackspyre.control.v1`) command envelopes with cryptographic identity, nonce, TTL, and target-digest binding.
3. **Strong Target Identity:** Bind actions to immutable process identity (PID + start time + image path + SHA-256) or exact file object identity — never bare process names or unvalidated paths.
4. **Protected-Target Rules:** Hard-coded fail-closed deny-lists for OS kernel/system processes (`System`, `csrss.exe`, `lsass.exe`, `wininit.exe`), critical system paths, network gateways, and BlackSpyre itself.
5. **Reversibility & Rollback:** Quarantine vaults preserve original metadata/ACLs/hashes for deterministic restore; every Stage 2/3 action defines an inverse rollback procedure.
6. **Rate Limits & Cooldowns:** Strict per-minute global caps and per-target cooldown windows to stop cascading self-inflicted outages.
7. **Persisted Circuit Breaker:** Automatic halt to `MONITORING` / `SIMULATE_ONLY` if failures, rollbacks, or unexpected side effects exceed threshold — manual audited reset required.
8. **Post-Action Verification:** Confirm target state actually changed (or cleanly report failure); never log success without OS-level verification.
9. **Immutable Audit Trail:** Hash-chained record linking triggering evidence, policy version/hash, approver, exact command digest, result, and rollback outcome.
10. **False-Positive Validation:** Benign baseline soak runs across real Windows developer, office, browser, and installer workloads proving acceptable precision before any rule becomes eligible for Stage 2/3.
11. **Failure Recovery & Safe Mode:** Crash during enforcement leaves the host bootable and network-recoverable; provide an offline local recovery path.
12. **No LLM/AI in Authorization or Enforcement:** Deterministic policy gates remain the sole authority.
