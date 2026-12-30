# BlackSpyre Enterprise Deployment Roadmap

This document distinguishes BlackSpyre's current **single-endpoint local deployment (`v0.2.0`)** from a future **multi-endpoint enterprise platform**. **None of the enterprise features below are implemented in `v0.2.0`.**

## Local v0.2 vs Future Enterprise

| Dimension | Local Single-Endpoint (`v0.2.0`) | Future Enterprise Control Plane |
| --- | --- | --- |
| **Deployment scope** | Single Windows host, loopback `127.0.0.1` | Fleet of hundreds/thousands of Windows (and optional Linux) endpoints |
| **Orchestration** | `LocalSupervisor` (`blackspyre start`) | OS Services + central fleet control plane |
| **Transport security** | Authenticated localhost gRPC (`127.0.0.1:50051`) | Mutual TLS (**mTLS**) with per-endpoint client certificates + rotation |
| **Endpoint identity** | Static `endpoint_id` in local YAML | Enrolled cryptographic identity (TPM/CNG-backed cert + hardware attestation) |
| **Storage** | Local SQLite WAL single-writer | Tiered central storage (Postgres/ClickHouse/object store) + local Sensor spool |
| **Fleet health** | Local `blackspyre status` / `doctor` | Central heartbeat aggregation, lag alerts, spool-pressure dashboards, stale-agent detection |
| **Policy & rule distribution** | Local YAML files in `config/` | Signed, versioned policy/rule bundles with staged canary rollout and automatic rollback |
| **Authentication & RBAC** | Single local analyst (`blackspyre_console_token` + one-time bootstrap) | Enterprise SSO (OIDC/SAML), MFA, role-based access control (Viewer, Analyst, Responder, Admin) |
| **Multi-tenancy / SOC** | Single local console | Central SOC queue, incident assignment, SLA tracking, cross-endpoint graph pivot |
| **High availability** | Single-node fail-safe | Horizontally scalable stateless API/ingest, replicated storage, multi-AZ backup/DR |
| **Updates** | Manual Python/Node upgrade | Cryptographically signed agent & rule updates with ring deployment and rollback |
| **Response execution** | Strictly `SIMULATE_ONLY` | Separate hardened privileged Response Executor with dual-control approval and scoped allowlists |

## Architectural Seams Already Preserved in v0.2.0

- **Versioned wire contracts:** `blackspyre.telemetry.v1` and `blackspyre.control.v1` Protobuf schemas already carry `endpoint_id`, `sensor_id`, `session_id`, `origin_mode`, and `sequence_number`.
- **Origin isolation:** `(origin_mode, endpoint_id)` isolation prevents cross-endpoint or `LAB_REPLAY` contamination in correlation, risk, deception, and incidents.
- **Port-based storage & secrets:** Repositories and `SecretStore` sit behind clean abstract interfaces (`src/blackspyre/ports/`), allowing local SQLite/DPAPI adapters to be swapped for enterprise Postgres/Vault/KMS implementations without rewriting domain or detection logic.
- **No permanent supervisor lock-in:** Core, Sensor, and API can be started independently by SCM, containers, or systemd without relying on `LocalSupervisor`.

## Phased Enterprise Path (Conceptual)

1. **v0.2.x:** Single-command local UX, separate credentials, status/doctor, roadmaps *(current)*.
2. **v0.3.x:** Native Windows Services + signed MSI installer + WebView2 thin desktop shell.
3. **v0.4.x:** Optional native C#/.NET ETW Sensor (reducing Sysmon dependency).
4. **v1.0+:** mTLS fleet enrollment, central control plane, signed rule distribution, SSO/RBAC, HA storage.
