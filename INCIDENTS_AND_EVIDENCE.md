# Incidents & Tamper-Evident Evidence

Incidents turn deterministic evidence into structured analyst investigations without deleting, overwriting, or replacing underlying telemetry.

## State Machine & Dispositions
- Validated states: `NEW → TRIAGING → INVESTIGATING → CONTAINED_SIMULATED → RESOLVED`, plus `RESOLVED → REOPENED`. Every transition is append-only with actor, timestamp, reason, and authorization context. `CONTAINED_SIMULATED` explicitly indicates simulation only.
- Dispositions (`UNDETERMINED`, `TRUE_POSITIVE`, `FALSE_POSITIVE`, `BENIGN_TRUE_POSITIVE`) preserve complete append-only history; marking `FALSE_POSITIVE` never erases findings or evidence.

## Deterministic Promotion, Grouping & Pinning
- Controlled by versioned `config/default/incidents.yaml` (`incident-policy-v1.0.0`): promotes on correlations, deception findings, high/critical atomic findings, entity active risk `>= 65.0`, or explicit validation rules (`bs.test.*`). Raw low-level events never create incidents.
- Groups into active incidents matching `(origin_mode, endpoint_id)` within `600s` **only** when non-host entity overlap or causal event/finding overlap exists — never timestamp proximity alone, never mixing `LIVE` and `LAB_REPLAY`.
- Activates M3 graph pinning (`pinned_subgraph_refs`) bounded to `64` nodes / `128` edges so investigation subgraphs survive hot-graph TTL eviction.

## Tamper-Evident Bundles & Standalone Verifier
- Exported bundles include `manifest.json`, `incident.json`, `timeline.jsonl`, `events.jsonl`, `findings.jsonl`, `correlations.jsonl`, `risk-ledger.jsonl`, `graph/{nodes,edges}.jsonl`, `deception.jsonl`, `audit.jsonl`, `config/metadata.json`, `integrity/hashes.sha256`, and `integrity/chain.json`.
- **Explicit Redaction (`redaction-v1.0.0`):** Strips secret-like keys and bearer values, masks usernames in `C:\Users\<name>\...`, truncates long command lines, and lists every redacted path under `x_redacted_fields` without mutating SQLite source rows.
- **Standalone Verification:** `blackspyre evidence verify <bundle>` requires **zero SQLite database access** and detects missing, modified, unexpected, or mismatched artifacts, unsupported schema versions, and broken/reordered SHA-256 chains.
- **Integrity Disclaimer:** SHA-256 hash chaining is **tamper-evident**, NOT an asymmetric digital signature or legal non-repudiation claim.
