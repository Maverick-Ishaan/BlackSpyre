import sys
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from blackspyre.config.models import (
    CollectorsConfig,
    HeartbeatConfig,
    LoggingConfig,
    SecretsConfig,
    SensorConfig,
    SpoolConfig,
    TransportClientConfig,
)
from blackspyre.sensor.adapters.filesystem import (
    FileSystemWatcherCollector,
    is_safe_watch_directory,
)
from blackspyre.sensor.runtime import SensorRuntime
from blackspyre.tools.preflight import CheckStatus, run_preflight


@pytest.mark.unit
def test_filesystem_watcher_rejects_drive_root() -> None:
    root = str(Path(".").resolve().anchor)
    ok, msg = is_safe_watch_directory(root)
    assert ok is False
    assert "root" in msg.lower()


@pytest.mark.unit
def test_preflight_m1_includes_telemetry_and_compatibility_checks() -> None:
    results = run_preflight(Path("config/default"))
    ids = {r.check_id for r in results}
    assert "platform.windows" in ids
    assert "config.grpc_port_match" in ids
    assert "telemetry.sysmon" in ids
    assert not any(r.status == CheckStatus.FAIL for r in results)


@pytest.mark.integration
def test_graceful_collector_failure_does_not_crash_sensor(tmp_path: Path) -> None:
    class FailingAdapter:
        @property
        def adapter_name(self) -> str:
            return "failing_test_adapter"

        def start(self) -> None:
            raise RuntimeError("boom on start")

        def stop(self) -> None:
            pass

        def read_records(self) -> Iterator[dict[str, object]]:
            raise RuntimeError("boom on read")

        def health(self) -> dict[str, object]:
            return {"adapter_name": self.adapter_name, "state": "FAILED", "last_error": "boom"}

    cfg = SensorConfig(
        environment="test",
        endpoint_id="ep-1",
        sensor_id="s-1",
        transport=TransportClientConfig(core_host="127.0.0.1", core_port=59999),
        spool=SpoolConfig(spool_dir=str(tmp_path / "spool")),
        heartbeat=HeartbeatConfig(interval_seconds=60),
        collectors=CollectorsConfig(enable_sysmon=False, enable_winevent=False),
        logging=LoggingConfig(log_dir=str(tmp_path / "logs")),
        secrets=SecretsConfig(provider="ephemeral_dev", secret_dir=str(tmp_path / "secrets")),
    )
    runtime = SensorRuntime(cfg, auth_token="tok", adapters=[FailingAdapter()])
    assert runtime.collect_once() == 0
    runtime.start()
    runtime.stop()


@pytest.mark.windows_only
@pytest.mark.integration
def test_filesystem_watcher_scoped_real_file_event(tmp_path: Path) -> None:
    if sys.platform != "win32":
        pytest.skip("Windows ReadDirectoryChangesW test")
    watch_dir = tmp_path / "watched"
    watch_dir.mkdir()
    watcher = FileSystemWatcherCollector([str(watch_dir)])
    watcher.start()
    try:
        time.sleep(0.2)
        target = watch_dir / "benign_marker.txt"
        target.write_text("benign", encoding="utf-8")
        deadline = time.monotonic() + 3.0
        records: list[dict[str, object]] = []
        while time.monotonic() < deadline and not records:
            records.extend(watcher.read_records())
            if not records:
                time.sleep(0.05)
        assert records, "Expected at least one real ReadDirectoryChangesW event"
        assert records[0]["collector_type"] == "filesystem"
        assert watcher.health()["state"] == "HEALTHY"
    finally:
        watcher.stop()
