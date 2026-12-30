# BlackSpyre — Architecture & Requirements Specification

**Status:** Finalized Pre-Implementation Specification (v1.0)
**Date:** 2026-12-30
**Scope:** Windows-first, local-first adaptive cyber defense platform (multi-endpoint-ready architecture)

---

## 1. Vision & Guiding Philosophy

BlackSpyre is a **Windows-first adaptive cyber defense platform** designed as a serious cybersecurity engineering and research system—not a basic antivirus, IDS, SIEM dashboard, or black-box AI classifier.

BlackSpyre continuously observes endpoint behavior, normalizes security telemetry, constructs a causal behavioral graph, correlates multi-event attack chains, maintains an explainable entity-level dynamic trust and risk ledger, integrates benign deception signals, preserves tamper-evident incident evidence, and enforces policy-gated defensive responses.

### Core Guiding Principles

1. **Observe aggressively. Respond conservatively.** Deep, continuous behavioral visibility paired with strict, reversible, policy-gated containment defaulting to `SIMULATE`.
2. **Deterministic core; advisory AI later.** Fundamental telemetry normalization, detection, correlation, trust/risk scoring, incident promotion, response policy, and enforcement must remain deterministic, testable, and auditable. No LLM or opaque ML model may participate directly in detection enforcement or containment authorization.
3. **Explainability as a first-class invariant.** BlackSpyre must always be able to answer *"Why was this considered suspicious?"* with complete provenance back to raw normalized events, rule predicates, graph edges, and score deltas.
4. **Privilege isolation & blast-radius containment.** Compromise of a less-privileged BlackSpyre component must not automatically grant the privileges of a more-sensitive component.
5. **No fake production telemetry.** Production views display only real observed events. Deterministic captured scenarios run strictly inside an explicitly labeled **`LAB/REPLAY`** mode.
6. **Honest security claims.** Exported evidence is **tamper-evident** (SHA-256 hash chaining and manifests), not automatically "courtroom-grade" or legally admissible; cryptographic signatures are not claimed until asymmetric signing is implemented.
7. **Defensive software only.** Zero malware, credential theft, exploitation, destructive payloads, persistence malware, hack-back, or uncontrolled attack automation.

---

## 2. Finalized Architectural Decisions (Interview Summary)

| # | Area | Finalized Decision |
|---|---|---|
| Q1 | Windows Telemetry Acquisition | **Hybrid pluggable sensor interface**: Sysmon + Windows Event Log + file watcher (`ReadDirectoryChangesW`/watchdog) for MVP; native ETW sensor backend added later behind the same contract. |
| Q2 | Backend Runtime Split | **Decoupled Python processes** with a frozen, versioned sensor protocol (`Sensor` → `Core/API` → `UI`). Allows swapping only the sensor to Rust/C# for native ETW later. |
| Q3 | Sensor-to-Core Transport | **Strict versioned gRPC + Protobuf** bidirectional streaming, bounded durable sensor-side disk spool, sequence numbers, ACKs, dedup IDs, backoff+jitter reconnect, replay, local auth, mTLS-ready, replay-protected commands. |
| Q4 | Storage & Causal Graph | **SQLite WAL** (dedicated batched single-writer) behind repository interfaces + **bounded in-memory typed causal graph** with TTL/eviction, pinning, and deterministic rebuild. Raw normalized events remain the immutable source of truth. |
| Q5 | Event Schema & Detection | **OCSF-aligned canonical event schema** with namespaced BlackSpyre extensions + **declarative YAML rule & correlation engine** (safe, no `eval()`), logically distinct atomic vs. correlation rules, intermediate rule IR for future Sigma import. |
| Q6 | Dynamic Trust & Risk | **Deterministic entity-level Trust/Risk Engine** with an immutable evidence ledger, separate baseline trust vs. active risk, exponential decay, diminishing returns, dedup, diversity bonus without double-counting, bounded cycle-safe propagation, versioned config, golden tests. |
| Q7 | Deception & Response | **Real benign local Deception Manager** (synthetic canary files/dirs first) + **Policy-Gated Response Engine** with strict 8-stage pipeline, mandatory `SIMULATE` default, explicit `APPROVAL_REQUIRED` and future `CONTROLLED_AUTO` modes, protected-target safeguards, circuit breakers. |
| Q8 | Incidents & Evidence | **Deterministic Incident State Machine** separating mutable workflow state from immutable evidence, causal/entity grouping (never timestamp-only), merge/split lineage, reopenable resolutions, subgraph pinning, SHA-256 tamper-evident manifests & hash chains, redaction policy. |
| Q9 | SOC Command Center | **React + TypeScript/Vite**, **OpenAPI-generated strict types**, **SSE with monotonic cursor / `Last-Event-ID` replay**, **Cytoscape.js** bounded causal graph, authenticated/audited REST mutations, hardened CORS/CSRF/CSP, untrusted-data rendering, desktop-first accessible UX. |
| Q10 | Testing & Safe Simulation | **Three-tier Safe Verification Harness** (Tier 1 replay/CI + golden & benign FP fixtures; Tier 2 benign Windows E2E simulations with guaranteed teardown; Tier 3 resilience/security/tamper tests) + measurable release metrics + first-class **`LAB/REPLAY`** mode. |
| Q11 | Privilege & Secrets | **Privilege-separated local processes** with minimal Windows ACLs, `127.0.0.1`-only FastAPI bind, **secret-store abstraction backed by DPAPI/Credential Manager**, preflight checker (no silent elevation), future isolated `Response Executor` service, threat model documented. |

---

## 3. Core Pipeline & High-Level Architecture

### 3.1 Logical Pipeline

```mermaid
flowchart LR
    EP["Windows Endpoint\n(Sysmon, WinEventLog, FS, Canaries)"] --> S["Sensor Process\n(Least-Priv Collector + Disk Spool)"]
    S -- "gRPC + Protobuf\n(Bidirectional Stream, Auth/mTLS)" --> ING["Ingestion & Dedup\n(Schema Validation, Ingest TS)"]
    ING --> NORM["Normalization\n(OCSF-aligned + Immutable Event Store)"]
    NORM --> GRAPH["Live Causal Graph\n(Bounded In-Memory + Persisted Edges)"]
    NORM --> DET["Atomic Detection Engine\n(YAML Rules via Safe IR)"]
    GRAPH --> CORR["Stateful Correlation Engine\n(Windows, Lineage, Bounded Paths)"]
    DET --> CORR
    DET --> TRUST["Dynamic Trust / Risk Engine\n(Evidence Ledger, Decay, Propagation)"]
    CORR --> TRUST
    TRUST --> INC["Incident Engine\n(State Machine, Pinning, Evidence)"]
    DET --> INC
    CORR --> INC
    INC --> RESP["Response Policy Engine\n(8-Stage Gate, SIMULATE Default)"]
    RESP -. "Future Disabled-by-Default\nAllowlisted Command" .-> EXEC["Isolated Response Executor\n(Separate Privileged Service)"]
    INC --> EV["Evidence & Audit Store\n(SQLite WAL + SHA-256 Manifests)"]
    RESP --> EV
    EV --> API["FastAPI Control Plane\n(127.0.0.1, OpenAPI, Auth, RBAC-ready)"]
    GRAPH --> API
    TRUST --> API
    API -- "SSE (Cursor Replay)" --> UI["SOC Command Center\n(React + TS + Cytoscape.js)"]
    UI -- "Audited REST Mutations" --> API
```

### 3.2 Process & Privilege Boundary Architecture

```mermaid
flowchart TB
    subgraph Browser["User Browser (Untrusted Runtime)"]
        UI["SOC Console SPA\n(React + TS, Strict CSP, Zero Secrets)"]
    end

    subgraph Unpriv["Unprivileged User Boundary"]
        API["FastAPI Service\n(127.0.0.1 Only, Auth, CSRF, CORS)"]
        CORE["BlackSpyre Core Engine\n(Normalizer, Graph, Rules, Trust, Incidents, Policy)"]
        DB[("SQLite WAL\n+ Evidence Bundles\n(Least-Priv ACL)")]
        SEC["Secret Store Interface\n(DPAPI / Cred Manager)"]
        LAB["LAB/REPLAY Harness\n(Isolated Replay Driver)"]
    end

    subgraph SensorPriv["Minimal Telemetry-Read Boundary"]
        SENS["Endpoint Sensor Process\n(Event Log Readers / Sysmon ACL\n+ Scoped Canary Paths)"]
        SPOOL[("Bounded Disk Spool\n(Least-Priv ACL)")]
        CAN["Synthetic Canary Assets\n(BlackSpyre-Owned Temp/Watch Dirs)"]
    end

    subgraph FutureExec["Future Privileged Boundary (Disabled in MVP)"]
        EXEC["Response Executor Service\n(Allowlisted Actions Only,\nNo Arbitrary Shell/PowerShell)"]
    end

    UI -- "HTTPS/HTTP Loopback\nSSE Read + Auth REST" --> API
    API <--> CORE
    CORE <--> DB
    CORE --> SEC
    LAB -. "Tagged REPLAY/LAB\nEvents" .-> CORE
    SENS <--> SPOOL
    CAN --> SENS
    SENS -- "gRPC + Protobuf\n(Token / Future mTLS)" --> CORE
    CORE -. "Authenticated, Target-Scoped,\nReplay-Protected Command" .-> EXEC
```

---

## 4. Component Architecture & Contracts

### 4.1 Telemetry Sensors & Preflight Checker (Q1, Q11)

- **Pluggable Sensor Contract:** All telemetry collectors implement a typed sensor adapter interface emitting raw/source-enveloped records tagged with collector identity, source channel, provider, record ID, and sensor timestamp.
- **MVP Sensor Backends:**
  - **Sysmon Operational Log** (`Microsoft-Windows-Sysmon/Operational`): process creation/termination (full command line, hashes, parent PID/GUID), network connections, DNS queries, image loads, selected file creation/deletion, selected registry/persistence events. Paired with a versioned, hardened BlackSpyre Sysmon configuration artifact.
  - **Windows Event Log** (selected Security/PowerShell/System channels, e.g., logon/logoff, account/group changes, script-block logging where available).
  - **File-System Watcher** (`ReadDirectoryChangesW` / `watchdog`): focused monitoring of explicitly configured directories and BlackSpyre-owned canary resources (avoiding unbounded full-disk thrashing).
  - **Persistence / Registry Monitor:** targeted monitoring of high-value persistence locations via Sysmon and/or scoped readers.
- **Degraded & Outage Visibility:** Sensors emit periodic heartbeats reporting adapter health, queue depth, spool usage, dropped counts, and lag.
- **Future Native ETW Sensor:** Because collection sits behind a frozen Protobuf/gRPC seam, a future Rust or C#/.NET ETW sensor can run alongside or replace the Python sensor with zero changes to normalization, graph, detection, scoring, or UI.
- **Preflight / Setup Checker:** Validates before startup and reports actionable remediation steps (never silently escalating privileges):
  - Sysmon presence, service state, and configuration version/compatibility
  - Windows Event Log channel accessibility and ACLs (e.g., `Event Log Readers` / scoped Sysmon read ACL)
  - File permissions for spool, SQLite DB, evidence exports, config, and secret storage
  - Localhost port availability and `127.0.0.1` bind enforcement
  - Python runtime/dependencies and local secret-store availability

### 4.2 Sensor-to-Core Transport & Versioned Protobuf Contract (Q2, Q3)

- **Protocol:** Strict, versioned **gRPC + Protobuf** schema (`blackspyre.telemetry.v1`, `blackspyre.control.v1`) supporting **bidirectional streaming**.
- **Schema Evolution:** Follow Protobuf backward-compatibility rules (never reuse field numbers, reserve removed tags, additive optional fields, explicit `schema_version`). Breaking changes require a new package major version.
- **Telemetry Envelope Requirements:**
  - Globally unique `event_id` for idempotent deduplication
  - Monotonic per-sensor/session `sequence_number` (detects gaps and reordering)
  - `sensor_timestamp` (UTC) and Core-assigned `ingest_timestamp` (UTC)
  - `endpoint_id`, `sensor_id`, `sensor_version`, `session_id`
  - `origin_mode` (`LIVE`, `SIMULATION`, `LAB_REPLAY`) — immutable origin marker
  - Source metadata (`collector_type`, `channel`, `provider`, `source_record_id`)
  - Strongly typed payload or versioned raw-event envelope
- **Reliability & Backpressure:**
  - **Sensor-side durable disk spool** (bounded size in MB and/or event count)
  - **Explicit overflow policy** (configurable: default drop-oldest non-critical telemetry while preserving heartbeats/canary/high-priority records, always incrementing and emitting `dropped_event_count` telemetry so loss is never silent)
  - **Bounded in-memory queues** with backpressure signals across sensor and Core ingestion
  - **Acknowledgement semantics:** Sensor deletes/advances spool cursors **only after explicit Core ACK** confirming durable persistence (or verified duplicate-already-persisted)
  - **Reconnect:** Exponential backoff with jitter; automatic ordered replay of unacknowledged spool entries upon reconnect
- **Security:**
  - **Authentication required even on localhost** (generated per-installation secret token stored via the secret-store interface; never a shipped default)
  - **mTLS-ready transport abstraction** for future remote endpoints (per-endpoint identity bound to client certificate)
  - **Core → Sensor Control Messages:** Authenticated, authorized, auditable, target-scoped, expiring, and **replay-protected** (unique command ID + nonce/sequence + TTL). Transport capability **never** implicitly exposes containment actions; Response Policy remains a completely separate boundary.

### 4.3 Canonical Event Schema (Q5)

- **OCSF-Aligned Taxonomy:** Semantically compatible with Open Cybersecurity Schema Framework (OCSF) concepts for core event classes:
  - `ProcessActivity` (create, terminate, image load, access)
  - `NetworkActivity` (connect, listen, close)
  - `DnsActivity` (query, response)
  - `FileSystemActivity` (create, read, write, rename, delete, permission change)
  - `RegistryActivity` (create/modify/delete key or value)
  - `AuthenticationActivity` (logon, logoff, privilege change)
  - `ScriptActivity` (PowerShell/script block metadata)
  - `DeceptionActivity` (namespaced extension for canary interaction)
  - `SensorHealthActivity` (heartbeat, spool/drop metrics, lag)
- **Namespaced Extensions:** BlackSpyre-specific concepts (e.g., `x_blackspyre.deception`, `x_blackspyre.provenance`, `x_blackspyre.origin_mode`, `x_blackspyre.ingest`) are strictly namespaced—never silently altering OCSF field semantics.
- **Immutability & Versioning:** Normalized events are **immutable** once written. Both Protobuf and Python domain models carry strict schema versions and validate at trust boundaries (Pydantic/strict typing).
- **Content Handling:** Telemetry strings (command lines, paths, script excerpts, usernames, hostnames) are treated as untrusted data throughout the pipeline and UI.

### 4.4 Persistence & Bounded In-Memory Causal Graph (Q4)

**Core Distinction:** Raw normalized security events are the **immutable source of truth** (forensic timeline). The live causal graph is a **derived analytical representation**.

- **Persistent Store (MVP):** **SQLite in WAL mode** with a **dedicated batched single-writer** actor/queue to eliminate `database is locked` contention under bursty ingestion.
  - Persists: normalized immutable events, graph node/edge records (with provenance links), detections, correlations, trust/risk evidence deltas & snapshots, incidents & workflow transition audit logs, deception asset inventory, response recommendations/approvals/executions/verifications, rule versions & audit records, SSE event cursor log, sensor heartbeats & checkpoints.
  - Explicit indexes for `timestamp`, `endpoint_id`, `entity_id`, `process_guid`/`pid`, `event_id` (unique dedup), `incident_id`, `rule_id`, and `cursor_id`.
- **Repository Abstraction:** Domain engines (normalization, graph, detection, correlation, trust, incidents, response, API) **must not** import SQLite directly. Clean repository interfaces enable:
  - Future migration to **PostgreSQL / TimescaleDB** for multi-endpoint deployments
  - Future addition of **DuckDB / Parquet** as a cold telemetry & threat-hunting archive
- **Bounded In-Memory Typed Causal Graph:**
  - Behind a graph repository/service interface (e.g., typed adjacency wrapper or `networkx`-backed adapter).
  - **Stable deterministic IDs** for nodes (`Host`, `Process`, `User`, `File`, `FileHash`, `RegistryKey`, `NetworkTarget`, `DnsDomain`, `DeceptionAsset`, `Incident`) and edges.
  - **Edge metadata:** relationship type (e.g., `SPAWNED`, `ACCESSED_FILE`, `WROTE_FILE`, `CONNECTED_TO`, `QUERIED_DNS`, `MODIFIED_REGISTRY`, `EXECUTED_BY`, `TRIGGERED_CANARY`, plus clearly flagged `INFERRED`/`CORRELATED` edges), `first_seen`, `last_seen`, `event_count`, and **provenance links** back to source `event_id`s.
  - **Temporal graph queries:** filter subgraphs and traversals by `[start_time, end_time]`.
  - **TTL & eviction:** explicit hot-graph eviction policy bounds RAM usage. Eviction **never** deletes persisted forensic evidence.
  - **Incident pinning:** nodes/edges attached to active or promoted incidents are pinned beyond normal hot-graph TTL.
  - **Deterministic reconstruction:** full restart or graph-cache loss rebuilds identical graph state from persisted events/nodes/edges.

### 4.5 Declarative YAML Detection & Correlation Engine (Q5)

- **Safety & Determinism:** Rules are declarative YAML validated against strict schemas **before activation**. **Zero** arbitrary Python execution, shell commands, `eval()`, `exec()`, or dynamic imports. Invalid rules **fail closed** (rejected and logged/audited) and never crash the pipeline.
- **Logical Separation in One DSL:**
  - **Atomic Rules:** stateless predicates evaluated against a single normalized event (field equality/contains/regex with safe complexity limits, CIDR, list lookups, process ancestry snapshot fields, suppression keys).
  - **Correlation Rules:** stateful multi-event rules evaluated across **temporal windows**, **process ancestry**, **entity relationships**, **bounded graph paths**, and **bounded event sequences**.
- **Intermediate Rule Representation (IR):** YAML compiles into a typed internal IR before evaluation. Future **Sigma rule import** translates supported Sigma atomic selectors/conditions into BlackSpyre IR—without making the core engine Sigma-dependent.
- **Rule Metadata & Lifecycle:**
  - Unique `rule_id`, semantic `version`, `enabled`, `status` (`experimental`/`stable`/`deprecated`)
  - Distinct `severity`, `confidence`, **MITRE ATT&CK** mappings (tactic + technique/sub-technique IDs), tags, references, false-positive notes, and tuning guidance
  - Optional signal contribution metadata consumed by the Trust/Risk Engine
  - **Auditable rule changes** (actor, timestamp, previous version hash, new version hash, validation outcome)
  - **Unit-test fixtures** attached per rule (positive matches, benign non-matches, edge cases)
- **Resource Limits:** Graph traversal during correlation enforces explicit **max depth**, **max visited nodes/edges**, **max sequence buffer size**, and **per-rule execution time budget** to prevent pathological rules or denial-of-service.
- **Explainable Output:** Every detection records the exact `event_id`s, `entity_id`s, matched predicate tree/values, rule ID & version, and (for correlations) the ordered sequence and graph path that triggered it.

### 4.6 Dynamic Trust & Risk Engine (Q6)

- **Separate Concepts:**
  - **Baseline / Reputation Trust** (long-lived confidence profile for entities such as signed/known paths, established users/hosts—future-extensible without assuming safety).
  - **Active Threat Risk** (short-lived threat pressure reacting to behavioral evidence).
- **Entity Classes:** Independent active-risk state for `Process`, `Host/Endpoint`, `User/Identity`, `File/FileHash`, `NetworkTarget`, and justified extensions (e.g., `DnsDomain`).
- **Immutable Evidence Ledger:** Every score change writes an immutable `EvidenceDelta` containing:
  - Target `entity_id`, previous score, delta, resulting score, risk band
  - Exact source provenance (`rule_id`/`version`, `detection_id`, `correlation_id`, `event_id`s)
  - `base_weight`, `confidence_factor`, `diminishing_returns_factor`, `decay_state`, `diversity_bonus`, `propagation_source` (parent entity, edge ID, relationship type, hop count, attenuation)
  - Configuration version ID used for the calculation
- **Mathematical Properties (Deterministic & Reproducible):**
  - Recomputable identically from the ordered evidence ledger and config version
  - **Positive & negative/exculpatory evidence** supported where explicitly justified; **absence of evidence never equals safety**
  - **Configurable exponential time decay** (per-evidence-class half-life)
  - **Diminishing returns** for repeated equivalent signals on the same entity
  - **Duplicate suppression:** duplicate telemetry or duplicate detections never inflate risk
  - **No double-counting:** correlated rules referencing the same underlying evidence apply explicit superseding/dedup accounting
  - **Diversity/corroboration bonus:** independent detections spanning distinct behaviors or MITRE ATT&CK tactics yield bounded amplification
  - **Bounded causal propagation:** risk propagates across graph edges with relationship-type weights, per-hop attenuation, max hop depth, time-window bounds, and **cycle protection** (visited-set / acyclic propagation per event wave)
  - **Explicit host aggregation policy:** entity risk never silently becomes host risk without a configured, transparent aggregation rule
- **Risk Bands:** Configurable bands (`Informational`, `Elevated`, `Suspicious`, `High`, `Critical`). Risk bands **inform** policy—a numeric score alone **never** authorizes destructive containment.
- **Config Governance:** All weights, caps, half-lives, propagation coefficients, and bands are versioned, config-driven, and audited on change. Protected by **golden-scenario regression tests**.
- **Future ML/Anomaly Seam:** Statistical or ML anomaly detectors may later submit *bounded* evidence signals through the exact same evidence ledger and remain subordinate to deterministic Response Policy.

### 4.7 Deception Manager (Q7)

- **Strictly Benign Assets:** Synthetic canary resources only. **Never** deploy real passwords, API keys, tokens, session cookies, credentials, or offensive traps/hack-back mechanisms.
- **MVP Scope:** Canary **files and directories** (clearly tagged/managed synthetic content).
- **Deferred Extensions:** Benign registry keys and localhost decoy TCP listener services behind the same decoy asset interface.
- **Lifecycle:** Explicit provisioning, ownership metadata, inventory registry, health verification, rotation, and guaranteed teardown.
- **Stable Identity & Pipeline Integrity:** Every decoy has a stable `deception_asset_id` represented as a typed node in the causal graph. Access events enter the **normal canonical telemetry pipeline** (`DeceptionActivity` / `FileSystemActivity`)—no fabricated shortcut detections.
- **Correlation Context:** Canary access is **high-value evidence, not automatic proof of compromise**. Rules and correlation must account for legitimate AV/EDR scanners, Windows Search indexing, backup tools, and explorer previews.

### 4.8 Policy-Gated Response Engine (Q7, Q11)

Enforces the strict 8-stage pipeline:

```mermaid
flowchart LR
    D["1. Detection &\nCorrelation"] --> R["2. Dynamic Risk\n& Evidence"]
    R --> REC["3. Response\nRecommendation"]
    REC --> POL["4. Response\nPolicy Gate"]
    POL --> AUTH["5. Authorization\n(Mode + Token)"]
    AUTH --> EXEC["6. Execution\nBoundary"]
    EXEC --> VER["7. Verification\n& Rollback Check"]
    VER --> AUD["8. Immutable\nAudit Record"]
```

- **Execution Modes:**
  - `SIMULATE` (**mandatory MVP default**): executes stages 1–5 and 8 identically to real response, stopping strictly at stage 6 (dry-run preview of exact action, target, impact, privilege required, and rollback plan).
  - `APPROVAL_REQUIRED`: requires explicit human-in-the-loop approval via scoped, expiring, replay-protected approval token.
  - `CONTROLLED_AUTO` (**future, disabled by default**): opt-in strictly *per action type* after validation. No automatic destructive containment in MVP.
- **Policy Evaluation Inputs (Never Score Alone):** Risk band + evidence quality/diversity + entity type + causal context + action risk + protected-target status + blast-radius assessment + active mode + rate-limit/cooldown state.
- **Safety Invariants:**
  - **Protected targets:** immutable safeguards for critical Windows processes (e.g., `System`, `csrss.exe`, `wininit.exe`, `services.exe`, `lsass.exe`, `svchost.exe` host constraints), critical OS paths, security tooling, and BlackSpyre's own processes/files/control channels.
  - No configurable detection rule may directly terminate or manipulate protected Windows processes.
  - **Action Metadata:** Every action type declares `action_id`, `privilege_requirement`, `reversibility` (`reversible`/`partially_reversible`/`irreversible`), `expected_impact`, `rollback_capability`, and `default_enabled` (destructive/high-impact actions default to `false`).
  - Prefer **reversible containment** (e.g., process suspend, scoped quarantine copy, tagged removable firewall rule) over destructive termination/deletion.
  - **Approval Tokens:** Cryptographically random, scoped to exact `(action_id, target_id, parameters_hash)`, short TTL, single-use (replay-protected), audited.
  - **Circuit Breakers & Limits:** Per-action/per-target cooldowns, global rate limits, and automatic fallback to `SIMULATE` (kill switch) upon repeated failures or unexpected system impact.
  - **Allowlisted Primitive Contract:** Never expose arbitrary `cmd.exe` / PowerShell / shell execution as a response primitive.

### 4.9 Incident Engine & Tamper-Evident Evidence Preservation (Q8)

```mermaid
stateDiagram-v2
    [*] --> New
    New --> Triaging
    Triaging --> Investigating
    Triaging --> Resolved
    Investigating --> ContainedOrSimulated
    Investigating --> Resolved
    ContainedOrSimulated --> Resolved
    Resolved --> Reopened
    Reopened --> Investigating
    Reopened --> Resolved
```

*(Note: Dispositions recorded on resolution include `true_positive`, `false_positive`, `benign_true_positive`, and `undetermined`.)*

- **Workflow vs. Evidence Separation:** Mutable current workflow state lives separately from append-only historical evidence and audit events. Every transition writes an immutable audit event recording `actor`, `timestamp`, `previous_state`, `new_state`, `reason`, `disposition` (when applicable), and `authorization_ref`.
- **Reopen Without Erasure:** Reopening a resolved incident preserves the full prior resolution record.
- **Deterministic Grouping & Promotion:**
  - Globally unique stable `incident_id`s.
  - Findings promote/attach using bounded combinations of **entity overlap, causal graph relationships, process lineage, endpoint identity, and temporal proximity**—**never** timestamp overlap alone.
  - Explicit `merged_into` / `split_from` lineage links preserve history rather than overwriting prior incidents.
- **Pinned Context:** Promoting an incident pins its relevant causal subgraph, detections, correlations, trust deltas, deception events, response audit trail, and referenced immutable normalized source events so later hot-graph TTL eviction cannot destroy investigation context.
- **Tamper-Evident Integrity & Portable Forensic Bundles:**
  - Artifacts hashed with **SHA-256** and recorded in a **versioned bundle manifest** (`incident_id`, `schema_version`, `export_timestamp`, artifact list, sizes, SHA-256 hashes, optional chain head, redaction policy applied).
  - Hash-chained audit/evidence logs use a **documented canonical serialization** (e.g., deterministic UTF-8 canonical JSON with sorted keys and strict numeric/timestamp formatting) so verification is reproducible.
  - **Standalone Verification Operation:** Detects missing, modified, reordered, or unexpected files/records inside an exported bundle.
  - **No False Signature Claims:** Manifest uses SHA-256 tamper-evidence only; asymmetric digital signing is deferred (clean interface seam reserved).
  - **Redaction / Minimization:** Export policies strip secrets and avoid silently bundling unrelated private user file contents; exports never gain access to the secret store.
  - **Out of Scope for MVP:** Heavy DFIR acquisition (full RAM dumps, raw disk/MFT imaging).

### 4.10 SOC Command Center & API Security (Q9)

- **Stack:** **React + TypeScript + Vite**, served as static assets (same-origin preferred). Business logic and security policy live exclusively in BlackSpyre Core—the frontend is replaceable.
- **Authoritative Contract:** **FastAPI OpenAPI** schema is the single source of truth. TypeScript client/types are **generated** from OpenAPI (no hand-duplicated backend models). API versioning is explicit (`/api/v1/...`). Runtime validation still executes at all trust boundaries.
- **Real-Time Delivery (SSE):**
  - Unidirectional **Server-Sent Events** for live updates, alerts, graph changes, health, and telemetry streams.
  - Monotonically ordered server cursors + **`Last-Event-ID`** reconnect replay.
  - Bounded replay retention window; if client cursor is too old, server signals explicit `RESYNC_REQUIRED` and client refreshes authoritative snapshot before resuming.
  - Persistent UI connection state badges: **`CONNECTED`**, **`RECONNECTING`**, **`STALE`**, **`OFFLINE`**. Never display stale data as live.
  - Distinct visual badges for **`LIVE`**, **`SIMULATION`**, and **`LAB/REPLAY`** activity.
- **Mutations & Hardening:**
  - All state-changing operations use **authenticated, server-authorized, audited REST endpoints**.
  - Response approvals require explicit confirmation UX + scoped authorization.
  - **CORS** restricted to expected console origin (no wildcards).
  - **CSRF** protections appropriate to authentication mechanism (e.g., `SameSite=Strict` + anti-CSRF token for cookie sessions, or strict header-borne token design).
  - Restrictive **Content Security Policy (CSP)** (no unsafe inline scripts/eval).
  - **Untrusted Data Rendering:** Telemetry strings, command lines, paths, script snippets, and analyst notes are rendered strictly as escaped text—never via unsafe HTML injection.
  - **Zero Secrets in JS:** Sensor/core tokens and privileged credentials are never returned by APIs or exposed to frontend JavaScript.
- **Interactive Attack Graph (`Cytoscape.js`):**
  - Typed nodes and relationships; clearly distinguish **observed** edges (solid/sourced) from **inferred/correlated** edges (dashed/tagged).
  - Temporal and attack-path highlighting.
  - Node/edge inspector exposes full provenance with bidirectional drill-down: `Graph ↔ Detection ↔ Source Event ↔ Risk Delta`.
  - Filters: time window, entity type, risk band, MITRE ATT&CK technique, relationship type, origin mode.
  - Bounded rendering via filtering/collapsing/pagination for large incidents so the browser stays responsive.
- **Primary Investigation Surfaces:**
  1. `Overview` (compact operational status, active incidents, sensor health—no decorative filler charts)
  2. `Incidents`
  3. `Investigation / Attack Graph`
  4. `Live Activity`
  5. `Entities` (risk/trust ledger + **`WHY`** breakdown)
  6. `Deception` (canary inventory & access evidence)
  7. `Response Center` (recommendations, policy decisions, approvals, `SIMULATE` previews, history, kill switch)
  8. `Detection Rules` (versions, validation status, ATT&CK coverage, audit history)
  9. `Sensors / Endpoints` (health, spool usage, dropped events, lag, preflight status)
  10. `Evidence` (bundles, manifests, SHA-256 verification status, redaction summary)
  11. `Audit` (append-only immutable system/analyst/policy log)
  12. `Settings` (modes, scoring config version, retention, `LAB/REPLAY` controls)
- **UX & Accessibility:** Desktop SOC workstation first (responsive layout); distinct visual indicators for `severity`, `confidence`, and `active_risk` (never color-only); keyboard-accessible investigation flows; first-class `loading`, `empty`, `degraded`, `disconnected`, and `error` states.

### 4.11 End-to-End Provenance Chain

Every object links forward and backward deterministically:

```text
Source Telemetry Record (channel, record_id, sensor_ts, endpoint_id)
  → Immutable Normalized Event (event_id, ingest_ts, OCSF class, origin_mode)
    → Graph Node / Edge (stable_id, relationship_type, provenance event_ids)
      → Detection / Correlation (rule_id@version, matched predicates, graph path)
        → Trust / Risk Evidence Delta (weight, confidence, decay, dedup, propagation)
          → Incident & Pinned Subgraph (incident_id, grouping rationale, workflow audit)
            → Response Recommendation → Policy Decision → Authorization → (Simulated/Real) Execution → Verification → Audit
```

---

## 5. `LAB/REPLAY` Mode & Three-Tier Safe Verification Harness (Q10)

The verification harness is a **first-class BlackSpyre subsystem**, not an afterthought.

### 5.1 `LAB/REPLAY` Mode
- Allows running deterministic, sanitized, captured scenarios through the **real** normalization, graph, detection, correlation, trust, incident, and simulated-response pipeline on any machine (including reviewer/demo machines with no malware and without modifying OS state).
- Every event, node, detection, risk delta, incident, and UI surface produced in this mode is persistently stamped and visually badged as **`LAB/REPLAY`**.
- Never mixes silently with `LIVE` endpoint telemetry (isolated namespace/filter or dedicated replay session).

### 5.2 Three Testing Tiers

| Tier | Purpose | Scope & Invariants |
|---|---|---|
| **Tier 1 — Deterministic Replay & CI** | Fast, reproducible regression testing (Windows & Linux CI) | Sanitized raw Sysmon/WinEventLog + canonical fixtures; golden scenarios asserting exact detections, graph edges, ATT&CK mappings, risk deltas, incident grouping & `SIMULATE` responses; curated **benign false-positive fixtures**; malformed, duplicated, delayed & out-of-order events; schema backward compatibility & dedup checks. |
| **Tier 2 — Benign Windows E2E Simulation** | Real kernel/OS telemetry proof on Windows | Purpose-built harmless scripts using only explicitly owned temp resources: controlled benign process trees, temp files/dirs, localhost TCP connects, disposable test registry entries, BlackSpyre-owned canaries. Every scenario declares prerequisites, expected telemetry, expected detections, and cleanup. **Guaranteed teardown on failure** + post-run cleanup verification. Default mode: `SIMULATE`. |
| **Tier 3 — Resilience, Security & Integrity** | Failure modes & security invariants | gRPC disconnect/reconnect & replay; spool capacity/overflow; duplicate delivery; malformed/unauthenticated messages; command replay protection; invalid rules failing closed; graph traversal limits & cycles; risk decay & duplicate suppression; policy denial & protected-target blocks; SSE disconnect/replay/resync; evidence bundle tampering, missing artifacts & manifest verification; DB restart/recovery & hot-graph rebuild; component failure without silent telemetry loss. |

*Note on Atomic Red Team:* Optional future evaluation **only** inside an isolated, disposable test VM—never an MVP prerequisite or CI requirement.

### 5.3 Tracked Telemetry & Quality Metrics
- Ingestion throughput (events/sec)
- Detection latency, correlation latency, incident promotion latency, response recommendation latency
- Dropped / deduplicated / replayed event counts
- False-positive count on curated benign fixture suite
- CPU, RAM, and disk overhead (sensor & Core separately)
- Sensor spool growth, peak utilization, and post-reconnect recovery time

---

## 6. Security Invariants, Secrets & Threat Model (Q11)

### 6.1 Secrets & Least-Privilege Storage
- **Secret-Store Interface:** Domain code depends strictly on an abstract `SecretStore` interface.
  - **Windows Runtime Implementation:** **Windows DPAPI / Windows Credential Manager**.
  - **Dev/CI Implementation:** Explicitly marked ephemeral secret provider; **production-like mode fails closed** if protected secret storage is unavailable.
- **Rules:** Store only strictly necessary secrets; zero hardcoded/default/committed credentials; never log secrets; never return secrets via API or expose to JS; local gRPC auth credentials generated during setup; key/credential rotation supported.
- **File ACLs:** Least-privilege NTFS ACLs applied separately to sensor spool, SQLite DB, evidence exports, configuration, and secret material. Evidence exports cannot read secret material.

### 6.2 Security Invariants (Non-Negotiable)
1. FastAPI binds strictly to `127.0.0.1` in local MVP.
2. Core engine, rule parser, trust engine, incident engine, and API run **unprivileged**.
3. Sensor holds **only** telemetry-read ACLs (e.g., Sysmon read) + explicitly owned canary directories.
4. No arbitrary shell/PowerShell execution primitive exists in Core or Response Executor contracts.
5. `SIMULATE` is the default mode; destructive/high-impact actions are disabled by default.
6. No numeric risk score alone may authorize containment.
7. Invalid rules fail closed and never stop detection.
8. Hot-graph eviction never deletes immutable normalized events or pinned incident evidence.
9. Silent event loss is prohibited (drops must increment auditable metrics/events).
10. Frontend never holds backend secrets or enforces authoritative security policy.

### 6.3 Component Threat Model

| Compromised Component | Attacker Capabilities / Risk | Architectural Containment & Mitigations |
|---|---|---|
| **Browser / SOC UI** | XSS via malicious command line/path, CSRF, malicious clickjacking, unauthorized approvals | Strict CSP; escaped text rendering only (zero unsafe HTML); restricted CORS; CSRF protection; no secrets in JS; server-side auth/RBAC; scoped confirmation & single-use approval tokens; full audit logging. |
| **FastAPI / Local API** | Request smuggling, auth bypass, rule injection, arbitrary file read via evidence export, DoS | `127.0.0.1`-only bind; unprivileged OS account; OpenAPI/runtime validation; declarative safe YAML rules (no `eval()`); path allowlists/redaction for exports; rate limits; zero privileged OS execution APIs. |
| **Analytical Core Engine** | Malicious/crafted telemetry parsing bug, ReDoS/graph-cycle DoS, DB corruption, rule bypass | Unprivileged account; Protobuf/Pydantic validation; bounded regex/graph-depth/time budgets; fail-closed rule loader; cycle-safe risk propagation; SQLite WAL + immutable audit hash chain; cannot invoke arbitrary OS actions (`Response Executor` disabled/separate). |
| **Endpoint Sensor** | Spoofed telemetry, spool exhaustion disk DoS, hijacked local process | Minimal read-only Event Log ACLs (cannot modify Core DB, API, rules, or execute arbitrary containment); bounded disk spool with overflow policy; authenticated gRPC identity; server-side schema validation & dedup; heartbeats detect tampering/silence. |
| **Future Response Executor** | Catastrophic host disruption, privilege escalation, unauthorized kill/quarantine | Separate hardened Windows Service; disabled in MVP; strictly allowlisted action primitives (no shell/PowerShell); authenticated, target-scoped, expiring, replay-protected commands; immutable protected-process/path safeguards; rate limits, circuit breakers & auto-disable; reversible-first actions; independent audit trail. |
| **Local Unauthorized Process** | Forged gRPC telemetry, reading DB/evidence/secrets, sniffing loopback | Per-install generated gRPC auth token (mTLS-ready); NTFS least-privilege ACLs on DB, spool, config, evidence; DPAPI/Cred Manager secret storage; localhost auth on API; preflight verification. |
| **Evidence / Rule Tampering** | Silent alteration of rules, score weights, audit logs, or exported bundles | Versioned & audited rule/config hashes; append-only workflow/audit tables; SHA-256 canonical hash chains & bundle manifests; standalone tamper verification; automated tamper tests in Tier 3. |

### 6.4 Prohibited Capabilities
BlackSpyre **must not** implement: malware, credential theft/dumping, offensive exploitation, destructive payloads, persistence malware, uncontrolled attack automation, hack-back/external attacker interaction, or real credentials as deception assets.

---

## 7. Planned Repository Structure *(Reference Only — Not Yet Created)*

```text
d:\BlackSpyre\
├── proto\                  # Versioned Protobuf schemas (telemetry.v1, control.v1)
├── config\                 # Hardened Sysmon config, default rules, scoring & policy YAML
├── sensor\                 # Decoupled endpoint sensor (Sysmon, WinEventLog, FS, spool, gRPC client)
├── core\                   # Unprivileged analytical engine (domain, repos, graph, rules, trust, incidents, policy, integrity)
├── api\                    # FastAPI v1 REST + OpenAPI + SSE cursor stream + auth/security middleware
├── executor\               # Future isolated privileged Response Executor contract & stub (disabled in MVP)
├── deception\              # Benign synthetic canary lifecycle manager
├── harness\                # First-class verification subsystem (Tier 1 fixtures, Tier 2 benign sims, Tier 3 resilience, LAB/REPLAY)
├── ui\                     # React + TypeScript/Vite + OpenAPI-generated client + Cytoscape.js console
├── tools\                  # Preflight checker, bundle verifier CLI, codegen scripts
├── tests\                  # Unit, golden-scenario, contract, tamper & security tests
└── docs\                   # Threat model details, runbooks, Sysmon setup guide, canonical hash spec
```

---

## 8. Future Extensions & Explicitly Deferred Features

- **Native ETW Sensor (Rust or C#/.NET):** Drops behind the frozen `telemetry.v1` gRPC/Protobuf contract alongside or replacing the Python sensor.
- **Multi-Endpoint Central Deployment:** Remote mTLS CA/PKI, per-endpoint certificate identity, policy push over bidirectional gRPC stream, **PostgreSQL / TimescaleDB** replacing SQLite behind repository interfaces.
- **Cold Telemetry Archive:** **DuckDB / Parquet** tier for multi-million-event historical hunting.
- **Sigma Rule Import Adapter:** Translates supported Sigma atomic rules into BlackSpyre's internal Rule IR.
- **Expanded Deception:** Benign registry key decoys and localhost decoy TCP listener services.
- **Cryptographic Bundle Signing:** Asymmetric digital signatures (e.g., Ed25519) layered onto the existing SHA-256 manifest integrity architecture.
- **Hardened Windows Services & Packaging:** Running `Sensor`, `Core/API`, and future `Response Executor` as separately hardened Windows Services (plus optional installer/signing).
- **`CONTROLLED_AUTO` Containment:** Explicit per-action opt-in after validation, executed exclusively via the isolated privileged `Response Executor`.
- **Advisory AI Analyst Assistant:** Read-only post-detection helper for incident investigation, natural-language attack-chain explanations, alert summarization, and analyst correlation suggestions—strictly outside detection, scoring, policy, and enforcement.
- **Isolated VM ATT&CK Validation:** Optional manual Atomic Red Team runs inside disposable test VMs.
- **Heavy DFIR Acquisition:** Full memory dumps and raw disk/MFT imaging.

---

## 9. Phased Implementation Roadmap

1. **Phase 0 — Foundations & Contracts:** Protobuf schemas (`telemetry.v1`, `control.v1`), canonical OCSF-aligned Pydantic models, repository & `SecretStore` interfaces, preflight checker, structured logging, CI skeleton.
2. **Phase 1 — Sensor, Transport & Storage:** Sysmon + WinEventLog + file watcher adapters, durable bounded disk spool, gRPC bidirectional server/client with local auth & reconnect replay, SQLite WAL dedicated batched single-writer, immutable event store, `LAB/REPLAY` core driver.
3. **Phase 2 — Graph, Rules & Correlation:** Bounded in-memory typed causal graph (TTL, pinning, deterministic rebuild), safe declarative YAML engine & Rule IR (atomic + stateful/graph correlation), rule validator & unit-test runner, ATT&CK metadata & full provenance.
4. **Phase 3 — Dynamic Trust, Deception & Incidents:** Evidence-ledger Trust/Risk engine (decay, diminishing returns, dedup, diversity, bounded cycle-safe propagation, golden tests), canary file/dir Deception Manager, deterministic Incident State Machine, SHA-256 manifests & standalone bundle verifier.
5. **Phase 4 — Policy-Gated Response (`SIMULATE`):** Full 8-stage pipeline, protected-target safeguards, action metadata registry, scoped approval tokens, rate limits/circuit breakers, `SIMULATE` previews, immutable audit trail (Response Executor disabled).
6. **Phase 5 — SOC Command Center:** FastAPI OpenAPI v1 hardening (CORS/CSRF/CSP/auth), SSE monotonic cursor replay, React + TS/Vite generated client, Cytoscape.js causal graph, all 12 investigation surfaces, `LAB/REPLAY` UI controls, accessibility & UI state handling.
7. **Phase 6 — Verification, Hardening & Portfolio Release:** Full Tier 1/2/3 harness completion, baseline performance/overhead benchmarks, threat-model audit, clean setup/demo docs & release acceptance sign-off.
8. **Phase 7+ — Post-MVP Evolution:** Native ETW sensor, Sigma importer, multi-endpoint mTLS/Postgres, DuckDB/Parquet cold archive, registry/localhost decoys, asymmetric signing, Windows Services, optional `CONTROLLED_AUTO`, advisory AI analyst.

---

## 10. Release Acceptance Criteria & Measurable Thresholds

Exact hardware-dependent numeric targets will be baselined on the reference Windows dev machine in Phase 1 and committed as CI/release gates before MVP sign-off.

| Category | Acceptance Gate |
|---|---|
| **Determinism & Correctness** | 100% of Tier 1 golden scenarios pass with exact expected detections, graph edges, ATT&CK mappings, risk deltas, incident groupings, and `SIMULATE` responses. |
| **False Positives** | Zero unexpected `Suspicious`/`High`/`Critical` incidents on the curated benign false-positive fixture suite. |
| **Resilience & Loss Accounting** | Zero silent event loss across Tier 3 disconnect/reconnect, restart, and overflow tests; 100% ACK-gated spool replay and accurate `dropped_event_count` reporting. |
| **Graph Integrity** | Deterministic 100% match between pre-restart and post-restart reconstructed causal graph; incident-pinned subgraphs survive hot-graph TTL eviction. |
| **Security & Policy** | 100% pass on unauthenticated gRPC/API rejection, command replay rejection, invalid-rule fail-closed tests, protected-target denial, and zero secrets in logs/API/JS. |
| **Evidence Integrity** | Standalone verifier detects 100% of tested missing, altered, reordered, or unexpected artifacts in tampered bundles. |
| **Real-Time UI** | SSE reconnect replays missed events via `Last-Event-ID` or triggers explicit resync; UI accurately reflects `CONNECTED`/`RECONNECTING`/`STALE`/`OFFLINE` and `LIVE`/`SIMULATION`/`LAB/REPLAY`. |
| **E2E Windows Proof** | 100% of Tier 2 benign Windows simulations trigger expected real telemetry and pass verified teardown (zero leftover artifacts). |
| **Performance & Overhead** | Benchmarked and regression-tracked targets established for: sustained ingestion throughput (events/sec), p95 detection/correlation/incident/recommendation latency, sensor & Core idle/active CPU & RAM budgets, and spool recovery time. |
| **Code & Contract Quality** | OpenAPI → TS client generation clean with zero drift; Protobuf backward-compatibility check passing; no direct SQLite imports outside repository layer; clean preflight pass under unprivileged Core account. |
