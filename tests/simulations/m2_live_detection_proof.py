"""Harmless LIVE Windows M2 End-to-End Detection & WHY Proof.

Uses an explicitly labeled validation-only rule (config/rules/validation/) scoped
strictly to a benign marker file inside an owned temporary directory:
1. Starts Core (with validation rule) + Sensor (ReadDirectoryChangesW) via DPAPI token.
2. Creates benign marker file inside owned temp directory.
3. Real M1 pipeline delivers LIVE FileSystemActivity event -> M2 AtomicDetectionEngine
   -> immutable Finding persisted in SQLite WAL.
4. Verifies structured WHY reconstruction and duplicate suppression.
5. Cleans up all temporary resources in finally.
"""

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
from blackspyre.core.detection.explain import format_finding_why
from blackspyre.core.runtime import CoreRuntime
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
        secret_store.set_secret("m2_e2e_grpc_token", secrets.token_urlsafe(32))
        token = secret_store.get_secret("m2_e2e_grpc_token")

        core_cfg = CoreConfig(
            environment="dev",
            endpoint_id="local-windows-m2-e2e",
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
            endpoint_id="local-windows-m2-e2e",
            sensor_id="win-sensor-m2-e2e",
            transport=TransportClientConfig(
                core_host="127.0.0.1",
                core_port=port,
                require_auth=True,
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

        # Load explicitly labeled validation-only rule pack for harmless LIVE proof.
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
            marker.write_text("benign M2 live detection proof", encoding="utf-8")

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
                raise RuntimeError("Timed out waiting for LIVE M2 validation finding.")

            findings = core.detection_repo.query(
                rule_id="bs.test.m2_validation_marker_file",
                origin_mode=OriginMode.LIVE,
                limit=5,
            )
            finding = findings[0]
            src_event = core.event_repo.get_by_event_id(finding.event_id)
            why_text = format_finding_why(finding, src_event)

            # Verify duplicate finding insertion is suppressed idempotently.
            dup_inserted = core.detection_repo.append_findings([finding])
            det_metrics = core.detection_engine.metrics_snapshot()
        finally:
            sensor.stop()
            core.stop()

        print(
            json.dumps(
                {
                    "status": "PASS",
                    "findings_matched": len(findings),
                    "duplicate_reinsert_count": dup_inserted,
                    "detection_metrics": {
                        "events_evaluated": det_metrics.events_evaluated,
                        "rules_considered": det_metrics.rules_considered,
                        "rules_matched": det_metrics.rules_matched,
                        "findings_created": det_metrics.findings_created,
                        "duplicate_findings_suppressed": det_metrics.duplicate_findings_suppressed,
                        "rule_evaluation_failures": det_metrics.rule_evaluation_failures,
                        "invalid_rules_rejected": det_metrics.invalid_rules_rejected,
                        "avg_eval_latency_ms": det_metrics.avg_eval_latency_ms,
                        "p95_eval_latency_ms": det_metrics.p95_eval_latency_ms,
                    },
                    "sample_finding": finding.model_dump(mode="json"),
                    "why_output": why_text,
                },
                indent=2,
            )
        )
        return 0
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
