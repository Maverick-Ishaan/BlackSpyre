# BlackSpyre Demo Guide (`LAB / REPLAY` | `SIMULATION ONLY`)

Launch the self-contained deterministic demo in a single command (requires `npm --prefix ui run build` first; uses an isolated temporary database — zero host mutation, zero persistent artifacts on exit):

```powershell
.\.venv\Scripts\blackspyre.exe demo --port 8443
```

1. Open `http://127.0.0.1:8443` in your browser.
2. Sign in with the one-time ephemeral token printed in your terminal (discarded on exit).
3. Walk through the end-to-end story:
   - **Overview:** Notice the persistent amber `LAB / REPLAY VISIBLE` banner, `CONNECTED` SSE indicator, `MODE: SIMULATE`, and degraded `sysmon` warning.
   - **Findings → `WHY`:** Inspect `bs.sysmon.powershell_encoded_cmd` and `bs.deception.canary_*` (rule hash, predicates, ATT&CK, provenance).
   - **Correlations → `WHY`:** Inspect `bs.corr.proc_then_deception` and `bs.corr.multi_canary_interaction`.
   - **Entities → Risk `WHY`:** Click `WHY` on `powershell.exe` to inspect the mathematical ledger breakdown.
   - **Investigation (Causal Graph):** Lazy-loads Cytoscape.js showing `OBSERVED` (solid) vs `INFERRED` (dashed) edges and the purple star `DECEPTION_ASSET` node. Click any node/edge for provenance.
   - **Deception:** Inspect `LAB Finance Canary` and `LAB Backup Canary` (`UNKNOWN_NO_PROCESS_CONTEXT` honestly displayed).
   - **Incidents:** Open the promoted incident → `WHY WAS THIS INCIDENT CREATED?` → timeline → append-only notes → SHA-256 audit chain → linked response recommendations.
   - **Evidence:** Verify the exported tamper-evident bundle (`VERIFIED — 13 artifacts checked`).
   - **Response Center:** Inspect `CIRCUIT BREAKER: CLOSED`, `Approval Required` (`TERMINATE_PROCESS` / `ISOLATE_ENDPOINT`), `Simulated Actions` (`COLLECT_EVIDENCE`), and `Denied By Policy` (`BLOCKED BY SAFETY POLICY`).
4. Press `Ctrl+C` in the terminal to exit; the temporary database, exports, and ephemeral token are automatically removed.
