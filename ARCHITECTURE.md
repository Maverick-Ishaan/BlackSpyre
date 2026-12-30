# BlackSpyre Architecture

BlackSpyre separates **collection**, **transport**, **persistence**, **analytical engines**, **policy**, **response simulation**, and **presentation** behind strict typed interfaces enforced by automated AST boundary tests (`tests/contract/test_architecture_boundaries.py`).

## Package Layout

| Layer | Path | Responsibilities |
| --- | --- | --- |
| Domain | `src/blackspyre/domain/` | Pure immutable Pydantic models (`CanonicalEvent`, `Finding`, `CorrelationFinding`, `GraphNode`/`GraphEdge`, `RiskEvidenceDelta`, `DeceptionAsset`, `Incident`, `ResponseRecommendation`). Zero DB/network/OS imports. |
| Ports | `src/blackspyre/ports/` | Abstract clock, secret store, and repository interfaces. |
| Contracts | `proto/blackspyre/{telemetry,control}/v1/` | Versioned Protobuf schemas + reproducible Python/gRPC stubs under `src/blackspyre/contracts/proto/`. |
| Sensor | `src/blackspyre/sensor/` | Native Windows Event Log (`win32evtlog`), scoped `ReadDirectoryChangesW` watcher, optional Sysmon adapter, crash-safe `DurableSpool`, authenticated gRPC client with backoff/jitter. |
| Storage | `src/blackspyre/core/storage/` | Sole package allowed to import `sqlite3`. SQLite WAL mode with dedicated batched single-writer (`SqliteSingleWriter`) and schema migrations v1–v7. |
| Engines | `src/blackspyre/core/{normalize,detection,graph,correlation,trust,deception,incidents,evidence,response}/` | Deterministic normalizers, Rule IR compiler/evaluator, bounded hot graph + rebuild, correlation engine, immutable risk ledger, benign `DeceptionManager`, `IncidentEngine`, SHA-256 evidence bundler, `ResponseEngine` (`SIMULATE_ONLY`). |
| API | `src/blackspyre/api/` | Loopback-only FastAPI `/api/v1` service, cookie+CSRF+Bearer auth, security headers/CSP, monotonic cursor SSE hub, OpenAPI export. |
| UI | `ui/src/` | React 19 + TypeScript + Vite + lazy-loaded Cytoscape.js console consuming `openapi-typescript`-generated types (`ui/openapi.json` → `ui/src/api/generated/schema.ts`). |

## Key Architectural Invariants

1. **Source of Truth:** Immutable normalized `CanonicalEvent` records persisted in SQLite WAL are the source of truth; the hot causal graph and risk snapshots are reconstructable analytical views.
2. **Origin Isolation:** Every record carries `LIVE` or `LAB_REPLAY`. Correlation buffers, incident grouping, deception matching, and response approvals strictly forbid cross-origin mixing.
3. **Storage Decoupling:** Only `core/storage/` imports `sqlite3`, enabling future migration to PostgreSQL/TimescaleDB without rewriting domain logic.
4. **Control Boundary:** `proto/blackspyre/control/v1/command.proto` forbids arbitrary shell/containment primitives; transport capability never grants enforcement authority.
5. **Single-Bundle Lazy Graph:** `AttackGraph` (Cytoscape.js) is code-split via `React.lazy`, keeping initial UI load at `316.49 kB` (`89.79 kB` gzip).
6. **Versioning Discipline:** Application release version is `0.1.0` (`pyproject.toml`, `src/blackspyre/__init__.py`, `ui/package.json`), distinct from the OpenAPI REST contract version (`1.0.0` for `/api/v1`) and Protobuf package versions (`telemetry.v1`, `control.v1`).
