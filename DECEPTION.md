# Benign Deception Layer

BlackSpyre manages strictly benign, synthetic, BlackSpyre-owned canary files (`CANARY_FILE`) and directories (`CANARY_DIRECTORY`).

## Safety Boundaries
- **Allowed:** Synthetic marker text (`BLACKSPYRE MANAGED CANARY`, `Asset ID`, *"Contains no real credentials or sensitive information."*) strictly inside the configured managed root.
- **Prohibited:** Real or fake usable credentials, API keys, SSH keys, executables, macro documents, registry decoys, localhost TCP listeners, hack-back, or outbound callbacks.
- **Path Safety (`core/deception/paths.py`):** Rejects bare drive roots, system directories (`Windows`, `Program Files`, `ProgramData\Microsoft`), top-level `Users` directories, `..` traversal, ADS, reserved Win32 names (`CON`, `NUL`, `COM1`, ...), executable/macro extensions, path conflicts (`O_CREAT | O_EXCL`), and symlinks / Windows reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`).

## Lifecycle & Telemetry Integration
- Validated transitions: `PLANNED → PROVISIONING → ACTIVE → DEGRADED → ROTATING → ACTIVE / TEARING_DOWN → REMOVED`.
- Interactions enter through the **same M1 telemetry pipeline** (`FILE_SYSTEM_ACTIVITY` → `DeceptionManager.resolve_telemetry_event()` → canonical `DECEPTION_ACTIVITY`), never fabricating shortcut detections or process attribution (`UNKNOWN_NO_PROCESS_CONTEXT` when source lacks process identity).
- **Bounded Self-Action Suppression:** Provisioning and teardown register narrow time-bounded `SuppressionWindow` entries scoped to `(asset_id, target_path, [starts_at, expires_at])`. Suppressed events remain persisted and audited; detection rules require `deception.suppressed == false`.
- **Health & Teardown:** Read-only SHA-256 verification detects tampering or removal without writing to the canary. Teardown verifies ownership marker before deletion and is idempotent while preserving inventory and audit history.
