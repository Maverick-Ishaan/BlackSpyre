# Policy-Gated Defensive Response Safety

> **Absolute MVP Invariant:** `SIMULATION ONLY — NO HOST MUTATION PERFORMED`.

## Allowlisted Action Taxonomy (`SIMULATE_ONLY`)

| Action | Blast Radius | Reversibility | Approval Required |
| --- | --- | --- | --- |
| `INCREASE_MONITORING` | `LOW` | `REVERSIBLE` | No |
| `COLLECT_EVIDENCE` | `LOW` | `REVERSIBLE` | No |
| `QUARANTINE_FILE` | `MEDIUM` | `PARTIALLY_REVERSIBLE` | Yes |
| `BLOCK_NETWORK_TARGET` | `MEDIUM` | `REVERSIBLE` | Yes |
| `TERMINATE_PROCESS` | `HIGH` | `IRREVERSIBLE` | Yes |
| `ISOLATE_ENDPOINT` | `CRITICAL` | `REVERSIBLE` | Yes |

No arbitrary shell, PowerShell, executable, path, or firewall rule action type exists.

## Defense-in-Depth Gates
1. **Fail-Closed Policy Config:** `ResponsePolicyConfig` rejects `CONTROLLED_AUTO`, `allow_controlled_auto=true`, and `enable_real_execution=true`.
2. **Protected Targets:** Critical Windows processes (`lsass.exe`, `csrss.exe`, `services.exe`, `svchost.exe`, etc.), BlackSpyre/uvicorn processes, system/DB/evidence paths, BlackSpyre-managed deception assets (`synthetic=True`), and ambiguous PID-only identities (`uncertain_no_guid`) return **`DENY` (`BLOCKED BY SAFETY POLICY`)**.
3. **No Risk-Alone Authorization:** Disruptive actions without correlation or deception evidence context return **`DENY`**.
4. **Single-Use Approvals:** Scoped to `(recommendation_id, action_type, target_entity_id, origin_mode, recommendation_digest)`, unique nonce, TTL (`900s`), replay-protected.
5. **Rate Limits & Circuit Breaker:** Per-incident/target/action/global caps, cooldown (`30s`), persisted `CLOSED`/`OPEN`/`HALF_OPEN` breaker (`failure_threshold: 3`).
6. **Executor Boundary:** Only `SimulationResponseExecutor` exists; no real Windows/PowerShell/Firewall/Process/Quarantine executor is implemented in MVP.
