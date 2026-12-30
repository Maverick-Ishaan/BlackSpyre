"""Harmless LIVE Windows M3 Graph & Risk Proof (honest attribution, no fabricated edges)."""

import json
import secrets
import shutil
import socket
import tempfile
import time
from pathlib import Path

from blackspyre.config.models import (
    ApiConfig,
    CollectorsConfig,
    CoreConfig,
    GrpcConfig,
    HeartbeatConfig,
    LoggingConfig,
    RuntimeConfig,
    SecretsConfig,
    SensorConfig,
    SpoolConfig,
    StorageConfig,
    TransportClientConfig,
)
from blackspyre.core.runtime import CoreRuntime
from blackspyre.core.trust.engine import format_risk_why
from blackspyre.domain.graph import EdgeType, GraphNodeType
from blackspyre.domain.origins import OriginMode
from blackspyre.platform.secrets_dpapi import DpapiSecretStore
from blackspyre.sensor.runtime import SensorRuntime


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_until(predicate: object, timeout_s: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if callable(predicate) and predicate():
            return True
        time.sleep(0.1)
    return False


def main() -> int:
    tmp_root = Path(tempfile.mkdtemp(prefix="blackspyre-m2-e2e-"))
    try:
        watch_dir = tmp_root / "watched"
        watch_dir.mkdir(parents=True, exist_ok=True)
        port = _free_port()

        secret_store = DpapiSecretStore(tmp_root / "secrets")
        secret_store.set_secret("m3_e2e_grpc_token", secrets.token_urlsafe(32))
        token = secret_store.get_secret("m3_e2e_grpc_token")

        core_cfg = CoreConfig(
            environment="dev",
            endpoint_id="local-windows-m3-e2e",
            api=ApiConfig(bind_host="127.0.0.1", bind_port=_free_port()),
            grpc=GrpcConfig(bind_host="127.0.0.1", bind_port=port, require_auth=True),
            storage=StorageConfig(
                data_dir=str(tmp_root / "core_data"),
                sqlite_filename="blackspyre.db",
                evidence_export_dir=str(tmp_root / "exports"),
            ),
            logging=LoggingConfig(log_dir=str(tmp_root / "core_logs")),
            secrets=SecretsConfig(provider="dpapi", secret_dir=str(tmp_root / "secrets")),
            runtime=RuntimeConfig(require_unprivileged=True),
        )
        sensor_cfg = SensorConfig(
            environment="dev",
            endpoint_id="local-windows-m3-e2e",
            sensor_id="win-sensor-m3-e2e",
            transport=TransportClientConfig(
                core_host="127.0.0.1", core_port=port, require_auth=True
            ),
            spool=SpoolConfig(spool_dir=str(tmp_root / "spool")),
            heartbeat=HeartbeatConfig(interval_seconds=5),
            collectors=CollectorsConfig(
                enable_winevent=False,
                enable_sysmon=False,
                enable_filesystem=True,
                watched_directories=[str(watch_dir)],
            ),
            logging=LoggingConfig(log_dir=str(tmp_root / "sensor_logs")),
            secrets=SecretsConfig(provider="dpapi", secret_dir=str(tmp_root / "secrets")),
        )

        core = CoreRuntime(
            core_cfg,
            auth_token=token,
            rule_dirs=[Path("config/rules/atomic"), Path("config/rules/validation")],
        )
        sensor = SensorRuntime(sensor_cfg, auth_token=token)
        core.start()
        sensor.start()
        try:
            time.sleep(0.3)
            marker = watch_dir / "blackspyre_m2_validation_marker.txt"
            marker.write_text("benign M3 live graph & risk proof", encoding="utf-8")

            ok = _wait_until(
                lambda: (
                    core.detection_repo.count(
                        rule_id="bs.test.m2_validation_marker_file",
                        origin_mode=OriginMode.LIVE,
                    )
                    >= 1
                ),
                timeout_s=10.0,
            )
            if not ok:
                raise RuntimeError("Timed out waiting for LIVE M3 validation finding.")

            nodes = core.graph_repo.list_recent_nodes(limit=20)
            file_nodes = [n for n in nodes if n.node_type == GraphNodeType.FILE]
            proc_nodes = [n for n in nodes if n.node_type == GraphNodeType.PROCESS]
            # Honest attribution invariant: ReadDirectoryChangesW has NO process attribution.
            if proc_nodes:
                raise RuntimeError("Unexpected fabricated Process node from FS watcher!")
            file_node = file_nodes[0]
            edges = core.graph_store.outgoing_edges(
                file_node.entity_id, origin_mode=OriginMode.LIVE
            )
            assert any(e.edge_type == EdgeType.OBSERVED_ON for e in edges)

            risk_exp = core.risk_engine.explain_entity_risk(file_node.entity_id)
            sig_before = core.graph_store.snapshot_signature()
            core.graph_store.reconstruct_from_repository()
            sig_after = core.graph_store.snapshot_signature()
            assert sig_before == sig_after
        finally:
            sensor.stop()
            core.stop()

        print(
            json.dumps(
                {
                    "status": "PASS",
                    "fabricated_process_nodes": len(proc_nodes),
                    "graph_rebuild_exact_match": sig_before == sig_after,
                    "graph_metrics": core.graph_store.metrics_snapshot().__dict__,
                    "risk_metrics": core.risk_engine.metrics_snapshot().__dict__,
                    "file_entity_id": file_node.entity_id,
                    "file_active_risk": risk_exp.active_risk,
                    "file_risk_band": risk_exp.risk_band.value,
                    "risk_why": format_risk_why(risk_exp),
                },
                indent=2,
            )
        )
        return 0
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
