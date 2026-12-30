# Detection & Correlation Engine

BlackSpyre evaluates immutable canonical events through a **purely declarative YAML Rule IR**. Rules are data — never executable code.

## Atomic Rules (`config/rules/atomic/`)

- Validated strictly by `DetectionRuleSpec` (`extra="forbid"`), compiled to typed `CompiledRuleIR`, and hashed deterministically (SHA-256).
- **10 active atomic rules** (0 rejected):
  - Windows Event Log (`bs.win.eventlog.dcom_10016`)
  - Filesystem (`bs.fs.temp_script_create`)
  - Sysmon Process / Network / Registry / DNS (`bs.sysmon.powershell_encoded_cmd`, `bs.sysmon.network_transfer_tool`, `bs.sysmon.registry_run_key`, `bs.sysmon.dns_reserved_invalid_domain`)
  - Benign Deception (`bs.deception.canary_modified`, `canary_renamed`, `canary_deleted`, `canary_accessed` — all require `deception.suppressed == false`)
- Supported bounded operators: `equals`, `not_equals`, `exists`, `not_exists`, `contains`, `contains_any`, `starts_with`, `ends_with`, `in`, `not_in`, `gt`, `gte`, `lt`, `lte`, bounded `regex` (`<= 8192` input chars), plus recursive `all` / `any` / `not`.
- **Fail-Closed Guarantee:** Malformed, oversized (>128 KB), duplicate, unknown-field, or unsafe-regex rules are rejected and audited without affecting valid active rules.
- **Explainability:** Every `Finding` stores exact rule version/hash, matched predicates (expected vs observed), source event provenance, and pinned offline MITRE ATT&CK references.

## Correlation Rules (`config/rules/correlation/`)

- **5 active correlation rules** (0 rejected):
  - `bs.corr.proc_net_and_file`
  - `bs.corr.proc_registry_persistence`
  - `bs.corr.graph_multi_behavior`
  - `bs.corr.proc_then_deception`
  - `bs.corr.multi_canary_interaction` (enforces `require_distinct_deception_asset_from_prev: true`)
- Strictly isolated per `(origin_mode, endpoint_id)`. Suppressed deception lifecycle events are unconditionally skipped.
- Bounded by temporal windows, buffer size, and max graph depth.
