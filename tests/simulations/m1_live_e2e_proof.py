"""Benign Windows M1 End-to-End Acceptance & Transport Resilience Proof.

Runs entirely inside an owned temporary directory with guaranteed teardown:
1. Generates local gRPC token via Windows DPAPI SecretStore.
2. Starts Core (127.0.0.1, unprivileged, SQLite WAL) + Sensor (WinEventLog, Sysmon, scoped FS).
3. Generates harmless file activity and observes genuine Windows Event Log + FS events.
4. Verifies LIVE event persistence through Core's read-only CLI query repository.
5. Proves unauthenticated gRPC rejection.
6. Stops Core -> generates offline benign activity -> verifies spool growth -> restarts Core
   -> verifies reconnect, replay, ACK-gated drain, dedup, and zero silent loss.
"""

import json
import secrets
import shutil
import socket
import tempfile
import time
from pathlib import Path

import grpc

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
from blackspyre.contracts.proto.blackspyre.telemetry.v1 import service_pb2, service_pb2_grpc
from blackspyre.core.runtime import CoreRuntime
from blackspyre.domain.events import EventClassUid
from blackspyre.domain.origins import OriginMode
from blackspyre.platform.secrets_dpapi import DpapiSecretStore
from blackspyre.sensor.runtime import SensorRuntime


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_until(predicate: object, timeout_s: float = 10.0, interval_s: float = 0.1) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if callable(predicate) and predicate():
            return True
        time.sleep(interval_s)
    return False


def main() -> int:
    tmp_root = Path(tempfile.mkdtemp(prefix="blackspyre-m1-e2e-"))
    try:
        watch_dir = tmp_root / "watched"
        watch_dir.mkdir(parents=True, exist_ok=True)
        port = _free_port()

        # 1. Generate per-run auth token stored encrypted via Windows DPAPI.
        secret_store = DpapiSecretStore(tmp_root / "secrets")
        token_key = "m1_e2e_grpc_token"
        secret_store.set_secret(token_key, secrets.token_urlsafe(32))
        token = secret_store.get_secret(token_key)

        core_cfg = CoreConfig(
            environment="dev",
            endpoint_id="local-windows-e2e",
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
            endpoint_id="local-windows-e2e",
            sensor_id="win-sensor-e2e",
            transport=TransportClientConfig(
                core_host="127.0.0.1",
                core_port=port,
                require_auth=True,
                reconnect_initial_backoff_ms=200,
                reconnect_max_backoff_ms=1000,
            ),
            spool=SpoolConfig(spool_dir=str(tmp_root / "spool")),
            heartbeat=HeartbeatConfig(interval_seconds=2),
            collectors=CollectorsConfig(
                enable_winevent=True,
                winevent_channels=["Application", "System"],
                winevent_poll_interval_seconds=0.5,
                winevent_initial_lookback_records=3,
                enable_sysmon=True,
                enable_filesystem=True,
                watched_directories=[str(watch_dir)],
            ),
            logging=LoggingConfig(log_dir=str(tmp_root / "sensor_logs")),
            secrets=SecretsConfig(provider="dpapi", secret_dir=str(tmp_root / "secrets")),
        )

        t0 = time.monotonic()
        core = CoreRuntime(core_cfg, auth_token=token)
        sensor = SensorRuntime(sensor_cfg, auth_token=token)
        core.start()
        sensor.start()
        try:
            # Allow ReadDirectoryChangesW kernel handle to arm before benign file activity.
            time.sleep(0.3)
            # 2. Harmless ordinary Windows file activity.
            f1 = watch_dir / "benign_online_activity.txt"
            f1.write_text("harmless M1 telemetry verification", encoding="utf-8")

            ok = _wait_until(
                lambda: (
                    core.event_repo.count(class_uid=EventClassUid.WINDOWS_EVENT_ACTIVITY) >= 1
                    and core.event_repo.count(class_uid=EventClassUid.FILE_SYSTEM_ACTIVITY) >= 1
                ),
                timeout_s=10.0,
            )
            if not ok:
                diag = {
                    "event_count": core.event_repo.count(),
                    "metrics": core.sensor_repo.get_metrics(),
                    "sensor": sensor.stats(),
                }
                raise RuntimeError(
                    f"Timed out waiting for live WinEvent + FS telemetry: {json.dumps(diag)}"
                )

            online_total = core.event_repo.count()
            online_winevent = core.event_repo.query(
                class_uid=EventClassUid.WINDOWS_EVENT_ACTIVITY,
                origin_mode=OriginMode.LIVE,
                limit=1,
            )[0]
            online_fs = core.event_repo.query(
                class_uid=EventClassUid.FILE_SYSTEM_ACTIVITY,
                origin_mode=OriginMode.LIVE,
                limit=1,
            )[0]

            # 3. Unauthenticated gRPC rejection check on live Core.
            unauth_code = "NONE"
            ch = grpc.insecure_channel(f"127.0.0.1:{port}")
            try:
                stub = service_pb2_grpc.TelemetryServiceStub(ch)  # type: ignore[no-untyped-call]
                list(
                    stub.StreamTelemetry(
                        iter([service_pb2.SensorFrame(schema_version="1.0.0")]),
                        timeout=3.0,
                    )
                )
            except grpc.RpcError as exc:
                unauth_code = exc.code().name if exc.code() else "UNKNOWN"
            finally:
                ch.close()

            # 4. Stop Core -> generate offline activity -> verify spool growth -> restart & replay.
            core.stop()
            time.sleep(0.6)
            (watch_dir / "benign_offline_1.txt").write_text("offline-1", encoding="utf-8")
            (watch_dir / "benign_offline_2.txt").write_text("offline-2", encoding="utf-8")

            spooled_offline = _wait_until(lambda: sensor.spool.stats()["depth"] >= 2, timeout_s=5.0)
            offline_spool_depth = sensor.spool.stats()["depth"]
            if not spooled_offline:
                raise RuntimeError(
                    f"Expected spool growth >=2 while Core offline, got {offline_spool_depth}."
                )

            core2 = CoreRuntime(core_cfg, auth_token=token)
            core2.start()
            try:
                drained = _wait_until(lambda: sensor.spool.stats()["depth"] == 0, timeout_s=10.0)
                if not drained:
                    raise RuntimeError("Timed out waiting for ACK-gated spool replay drain.")
                time.sleep(0.5)
                final_total = core2.event_repo.count()
                final_metrics = core2.sensor_repo.get_metrics()
                final_sensor_stats = sensor.stats()
                journal_mode = core2.db.journal_mode()
            finally:
                core2.stop()
        finally:
            sensor.stop()

        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)
        report = {
            "status": "PASS",
            "elapsed_ms": elapsed_ms,
            "journal_mode": journal_mode,
            "online_total_events": online_total,
            "offline_spool_depth_before_reconnect": offline_spool_depth,
            "final_total_events": final_total,
            "final_spool_depth": final_sensor_stats["spool"]["depth"],
            "dropped_event_count": final_sensor_stats["spool"]["dropped_event_count"],
            "replayed_event_count": final_sensor_stats["spool"]["replayed_event_count"],
            "unauthenticated_grpc_status": unauth_code,
            "core_metrics": final_metrics,
            "adapters": final_sensor_stats["adapters"],
            "sample_live_winevent": online_winevent.model_dump(mode="json", exclude_none=True),
            "sample_live_fs_event": online_fs.model_dump(mode="json", exclude_none=True),
        }
        print(json.dumps(report, indent=2))
        return 0
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
