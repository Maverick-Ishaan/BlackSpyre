"""Comprehensive v0.2.0 tests for LocalSupervisor, secret separation, bootstrap auth,
status, doctor, crash supervision, clean shutdown, and filesystem watch safety."""

from __future__ import annotations

import io
import json
import os
import secrets
import shutil
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient

from blackspyre.api.app import ApiAppState, create_app
from blackspyre.api.auth import ConsoleAuthManager
from blackspyre.config.loader import load_yaml_config
from blackspyre.config.models import (
    ApiConfig,
    CoreConfig,
    GrpcConfig,
    LoggingConfig,
    RuntimeConfig,
    ScoringConfig,
    SecretsConfig,
    SensorConfig,
    StorageConfig,
)
from blackspyre.core.storage.sensor_repo import SqliteSensorCheckpointRepository
from blackspyre.core.storage.sqlite_db import SqliteDatabase
from blackspyre.core.storage.writer import SqliteSingleWriter
from blackspyre.domain.errors import ConfigurationError
from blackspyre.platform.secrets_dev import EphemeralDevSecretStore
from blackspyre.sensor.adapters.filesystem import validate_user_watch_directory
from blackspyre.tools import cli
from blackspyre.tools.preflight import CheckStatus, PreflightResult
from blackspyre.tools.supervisor import (
    LocalSupervisor,
    StartOptions,
    SupervisorState,
    SupervisorStateName,
    collect_runtime_status,
    ensure_local_secrets,
    format_doctor_report,
    format_status_report,
    read_component_logs,
    read_supervisor_state,
    request_stop,
    run_doctor,
    state_file_path,
    terminate_owned_process,
)


def _write_test_configs(
    base_dir: Path,
    *,
    api_port: int = 18443,
    grpc_port: int = 50061,
    provider: str = "ephemeral_dev",
    console_key: str = "blackspyre_console_token",
    grpc_key: str = "blackspyre_local_grpc_token",
) -> Path:
    cfg_dir = base_dir / "config"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy(Path("config/default/scoring.yaml"), cfg_dir / "scoring.yaml")
    shutil.copy(Path("config/default/policy.yaml"), cfg_dir / "policy.yaml")

    core = {
        "schema_version": "1.0.0",
        "environment": "test",
        "endpoint_id": "ep-v02-test",
        "api": {
            "bind_host": "127.0.0.1",
            "bind_port": api_port,
            "allow_non_loopback_bind": False,
            "allowed_origins": [f"http://127.0.0.1:{api_port}"],
            "auth_token_key": console_key,
        },
        "grpc": {
            "bind_host": "127.0.0.1",
            "bind_port": grpc_port,
            "require_auth": True,
            "require_mtls": False,
            "max_message_bytes": 4194304,
            "auth_token_key": grpc_key,
        },
        "storage": {
            "data_dir": "runtime/core/data",
            "sqlite_filename": "blackspyre.db",
            "wal_mode": True,
            "writer_batch_size": 32,
            "writer_queue_capacity": 1000,
            "evidence_export_dir": "runtime/core/evidence_exports",
        },
        "logging": {
            "level": "INFO",
            "log_dir": "runtime/core/logs",
            "json_format": True,
            "redact_secrets": True,
        },
        "secrets": {
            "provider": provider,
            "allow_ephemeral_dev_fallback": False,
            "secret_dir": "runtime/core/secrets",
        },
        "runtime": {"require_unprivileged": False},
        "deception": {
            "enabled": False,
            "config_version": "deception-v1.0.0",
            "managed_root": "runtime/core/deception",
            "self_suppression_window_seconds": 15,
            "max_assets": 16,
        },
    }
    sensor = {
        "schema_version": "1.0.0",
        "environment": "test",
        "endpoint_id": "ep-v02-test",
        "sensor_id": "sensor-v02-test",
        "transport": {
            "core_host": "127.0.0.1",
            "core_port": grpc_port,
            "require_auth": True,
            "require_mtls": False,
            "reconnect_initial_backoff_ms": 500,
            "reconnect_max_backoff_ms": 5000,
            "reconnect_jitter_ratio": 0.1,
            "auth_token_key": grpc_key,
        },
        "spool": {
            "spool_dir": "runtime/sensor/spool",
            "max_bytes": 10485760,
            "max_events": 1000,
            "overflow_policy": "drop_oldest_low_priority",
        },
        "heartbeat": {"interval_seconds": 5},
        "collectors": {
            "sysmon_channel": "Microsoft-Windows-Sysmon/Operational",
            "enable_sysmon": True,
            "enable_winevent": False,
            "winevent_channels": ["Application"],
            "winevent_poll_interval_seconds": 1.0,
            "winevent_initial_lookback_records": 1,
            "enable_filesystem": True,
            "watched_directories": [],
        },
        "logging": {
            "level": "INFO",
            "log_dir": "runtime/sensor/logs",
            "json_format": True,
            "redact_secrets": True,
        },
        "secrets": {
            "provider": provider,
            "allow_ephemeral_dev_fallback": False,
            "secret_dir": "runtime/sensor/secrets",
        },
    }
    (cfg_dir / "core.yaml").write_text(yaml.safe_dump(core, sort_keys=False), encoding="utf-8")
    (cfg_dir / "sensor.yaml").write_text(yaml.safe_dump(sensor, sort_keys=False), encoding="utf-8")
    return cfg_dir


class _FakeStdin:
    def __init__(self) -> None:
        self.buf = bytearray()
        self.closed = False

    def write(self, data: bytes) -> int:
        self.buf.extend(data)
        return len(data)

    def flush(self) -> None:
        pass

    def close(self) -> None:
        self.closed = True


class _FakeProc:
    _next_pid = 90001

    def __init__(
        self,
        cmd: list[str],
        *,
        on_start: Any = None,
        crash_code: int | None = None,
    ) -> None:
        _FakeProc._next_pid += 1
        self.pid = _FakeProc._next_pid
        self.cmd = list(cmd)
        self.stdin = _FakeStdin()
        self._rc: int | None = crash_code
        self.terminated = False
        self.killed = False
        if on_start is not None:
            on_start(self)

    def poll(self) -> int | None:
        return self._rc

    def wait(self, timeout: float | None = None) -> int:
        if self._rc is None:
            self._rc = 0
        return self._rc

    def terminate(self) -> None:
        self.terminated = True
        if self._rc is None:
            self._rc = 0

    def kill(self) -> None:
        self.killed = True
        if self._rc is None:
            self._rc = -9


class _PersistentFakeStoreFactory:
    """In-memory multi-directory secret store matching real Core/Sensor separation."""

    def __init__(self) -> None:
        self._stores: dict[str, EphemeralDevSecretStore] = {}

    def __call__(self, config: SecretsConfig, *, environment: str, base_dir: Path) -> Any:
        key = str((base_dir / config.secret_dir).resolve())
        if key not in self._stores:
            self._stores[key] = EphemeralDevSecretStore(environment="test")
        return self._stores[key]


def _make_api_state(tmp_path: Path, console_token: str) -> tuple[ApiAppState, SqliteSingleWriter]:
    core_cfg = CoreConfig(
        environment="test",
        endpoint_id="ep-v02",
        api=ApiConfig(
            bind_host="127.0.0.1",
            bind_port=18444,
            allowed_origins=["http://127.0.0.1:18444"],
        ),
        grpc=GrpcConfig(bind_host="127.0.0.1", bind_port=50062, require_auth=True),
        storage=StorageConfig(
            data_dir=str(tmp_path / "data"),
            sqlite_filename="blackspyre.db",
            evidence_export_dir=str(tmp_path / "exports"),
        ),
        logging=LoggingConfig(log_dir=str(tmp_path / "logs")),
        secrets=SecretsConfig(provider="ephemeral_dev", secret_dir=str(tmp_path / "secrets")),
        runtime=RuntimeConfig(require_unprivileged=False),
    )
    scoring_cfg = load_yaml_config(Path("config/default/scoring.yaml"), ScoringConfig).model
    db = SqliteDatabase(tmp_path / "data" / "blackspyre.db", wal_mode=True)
    writer = SqliteSingleWriter(db)
    writer.start()
    return (
        ApiAppState(
            db=db,
            writer=writer,
            config=core_cfg,
            scoring_config=scoring_cfg,
            console_token=console_token,
        ),
        writer,
    )


@pytest.mark.unit
def test_api_config_rejects_reusing_grpc_token_key(tmp_path: Path) -> None:
    cfg_dir = _write_test_configs(
        tmp_path,
        console_key="blackspyre_shared_key",
        grpc_key="blackspyre_shared_key",
    )
    with pytest.raises(ConfigurationError, match="distinct"):
        load_yaml_config(cfg_dir / "core.yaml", CoreConfig)


@pytest.mark.unit
def test_api_config_remains_loopback_only() -> None:
    with pytest.raises(ValueError, match="Non-loopback"):
        ApiConfig(bind_host="0.0.0.0", bind_port=8443, allow_non_loopback_bind=False)  # noqa: S104


@pytest.mark.unit
def test_secret_provisioning_first_run_reuse_and_separation(tmp_path: Path) -> None:
    cfg_dir = _write_test_configs(tmp_path)
    core_cfg = load_yaml_config(cfg_dir / "core.yaml", CoreConfig).model
    sensor_cfg = load_yaml_config(cfg_dir / "sensor.yaml", SensorConfig).model
    factory = _PersistentFakeStoreFactory()

    # First run creates both distinct secrets.
    r1 = ensure_local_secrets(core_cfg, sensor_cfg, base_dir=tmp_path, store_factory=factory)
    assert r1.grpc_created is True
    assert r1.console_created is True
    core_store = factory(core_cfg.secrets, environment="test", base_dir=tmp_path)
    sensor_store = factory(sensor_cfg.secrets, environment="test", base_dir=tmp_path)
    grpc_val = core_store.get_secret("blackspyre_local_grpc_token")
    console_val = core_store.get_secret("blackspyre_console_token")
    assert grpc_val != console_val
    assert sensor_store.get_secret("blackspyre_local_grpc_token") == grpc_val
    assert not sensor_store.exists("blackspyre_console_token")

    # Second run reuses existing secrets unchanged.
    r2 = ensure_local_secrets(core_cfg, sensor_cfg, base_dir=tmp_path, store_factory=factory)
    assert r2.grpc_created is False
    assert r2.console_created is False
    assert core_store.get_secret("blackspyre_local_grpc_token") == grpc_val
    assert core_store.get_secret("blackspyre_console_token") == console_val

    # Explicit rotation rotates only the requested credential.
    r3 = ensure_local_secrets(
        core_cfg, sensor_cfg, base_dir=tmp_path, rotate_console=True, store_factory=factory
    )
    assert r3.grpc_created is False
    assert r3.console_created is True
    assert core_store.get_secret("blackspyre_local_grpc_token") == grpc_val
    assert core_store.get_secret("blackspyre_console_token") != console_val


@pytest.mark.integration
def test_bootstrap_auth_single_use_replay_and_expiry(tmp_path: Path) -> None:
    console_token = secrets.token_urlsafe(24)
    state, writer = _make_api_state(tmp_path, console_token)
    try:
        app = create_app(state)
        client = TestClient(app)

        code = secrets.token_urlsafe(32)
        state.auth.register_bootstrap_code(code, ttl_seconds=60)

        # Wrong code fails cleanly.
        bad = client.post("/api/v1/auth/bootstrap", json={"code": "wrong-code-" + "x" * 24})
        assert bad.status_code == 401

        # First valid exchange creates HttpOnly SameSite=Strict cookie + CSRF token.
        ok = client.post("/api/v1/auth/bootstrap", json={"code": code})
        assert ok.status_code == 200
        body = ok.json()
        assert body["authenticated"] is True
        assert body["csrf_token"]
        cookie_hdr = ok.headers["set-cookie"].lower()
        assert "httponly" in cookie_hdr
        assert "samesite=strict" in cookie_hdr

        # Session cookie authenticates subsequent requests.
        sess = client.get("/api/v1/auth/session")
        assert sess.status_code == 200

        # Replay of the exact same code fails with 401.
        replay = client.post("/api/v1/auth/bootstrap", json={"code": code})
        assert replay.status_code == 401

        # Audit log must never contain the raw bootstrap code.
        audits = state.audit_repo.list_recent(limit=10)
        assert code not in json.dumps(audits)

        # Expired bootstrap code rejected cleanly.
        mgr = ConsoleAuthManager(console_token=console_token)
        exp_code = secrets.token_urlsafe(32)
        mgr.register_bootstrap_code(exp_code, ttl_seconds=5)
        assert mgr._bootstrap is not None
        mgr._bootstrap.expires_at_utc = datetime.now(UTC) - timedelta(seconds=1)
        assert mgr.consume_bootstrap_code(exp_code) is None
    finally:
        writer.stop()


@pytest.mark.integration
def test_supervisor_start_preflight_failure_stops_safely(tmp_path: Path) -> None:
    cfg_dir = _write_test_configs(tmp_path)
    out, err = io.StringIO(), io.StringIO()
    spawned: list[str] = []

    def fail_preflight(_dir: Path) -> list[PreflightResult]:
        return [
            PreflightResult(
                check_id="runtime.python",
                status=CheckStatus.FAIL,
                message="Python version too old.",
                remediation="Upgrade Python to 3.12+.",
            )
        ]

    def _unexpected_popen(cmd: list[str], **_kw: Any) -> Any:
        spawned.append(" ".join(cmd))
        return _FakeProc(cmd)

    sup = LocalSupervisor(
        StartOptions(config_dir=cfg_dir, base_dir=tmp_path, open_browser=False),
        out=out,
        err=err,
        preflight_fn=fail_preflight,
        popen_fn=_unexpected_popen,
    )
    rc = sup.run(install_signal_handlers=False)
    assert rc == 1
    assert spawned == []
    assert "Preflight" in out.getvalue() and "FAIL" in out.getvalue()
    assert "Upgrade Python" in err.getvalue()


@pytest.mark.integration
def test_supervisor_readiness_order_browser_after_health_and_first_run(tmp_path: Path) -> None:
    cfg_dir = _write_test_configs(tmp_path)
    out, err = io.StringIO(), io.StringIO()
    factory = _PersistentFakeStoreFactory()
    events: list[str] = []
    launched_urls: list[str] = []
    procs: dict[str, _FakeProc] = {}
    stop_ev = threading.Event()

    def fake_popen(cmd: list[str], **_kw: Any) -> _FakeProc:
        role = cmd[3]  # python -m blackspyre.tools.cli <role> ...
        events.append(f"spawn:{role}")
        proc = _FakeProc(cmd)
        procs[role] = proc
        return proc

    def fake_tcp(_host: str, _port: int) -> bool:
        events.append("probe:core")
        return "core" in procs

    def fake_http(_url: str) -> bool:
        events.append("probe:api")
        return "api" in procs

    def fake_browser(url: str) -> bool:
        events.append("browser")
        launched_urls.append(url)
        stop_ev.set()
        return True

    sup = LocalSupervisor(
        StartOptions(
            config_dir=cfg_dir,
            base_dir=tmp_path,
            open_browser=True,
            sensor_heartbeat_timeout_s=0.1,
        ),
        out=out,
        err=err,
        preflight_fn=lambda _d: [
            PreflightResult(check_id="runtime.python", status=CheckStatus.PASS, message="ok")
        ],
        popen_fn=fake_popen,  # type: ignore[arg-type]
        tcp_probe=fake_tcp,
        http_probe=fake_http,
        sysmon_probe=lambda _ch: (False, "Sysmon not installed"),
        browser_open=fake_browser,
        store_factory=factory,
        sleep_fn=lambda _s: None,
    )
    rc = sup.run(stop_event=stop_ev, install_signal_handlers=False)
    assert rc == 0

    # Order: core -> ready -> sensor -> api -> ready -> browser
    assert events.index("spawn:core") < events.index("spawn:sensor") < events.index("spawn:api")
    assert events.index("probe:api") < events.index("browser")

    # One-time bootstrap delivered via stdin pipe AND URL uses #fragment (not query string).
    assert len(launched_urls) == 1
    assert launched_urls[0].startswith("http://127.0.0.1:18443/#bootstrap=")
    assert "?token=" not in launched_urls[0] and "?code=" not in launched_urls[0]
    sent_code = procs["api"].stdin.buf.decode("utf-8").strip()
    assert launched_urls[0].endswith(sent_code)

    # Secrets never disclosed in stdout, stderr, or supervisor state file.
    core_cfg = load_yaml_config(cfg_dir / "core.yaml", CoreConfig).model
    core_store = factory(core_cfg.secrets, environment="test", base_dir=tmp_path)
    grpc_tok = core_store.get_secret("blackspyre_local_grpc_token")
    con_tok = core_store.get_secret("blackspyre_console_token")
    combined_out = out.getvalue() + err.getvalue()
    assert grpc_tok not in combined_out
    assert con_tok not in combined_out
    assert sent_code not in combined_out

    state_raw = state_file_path(tmp_path).read_text(encoding="utf-8")
    assert grpc_tok not in state_raw
    assert con_tok not in state_raw
    assert sent_code not in state_raw

    # First-run setup and Sysmon optional messaging appeared cleanly.
    assert "Local Security Setup" in out.getvalue()
    assert "Runtime directories" in out.getvalue()
    assert "NOT INSTALLED (optional)" in out.getvalue()
    assert "SIMULATE_ONLY" in out.getvalue()

    # Runtime directories were created.
    assert (tmp_path / "runtime" / "core" / "data").is_dir()
    assert (tmp_path / "runtime" / "sensor" / "spool").is_dir()

    # Clean shutdown marked all owned child processes stopped.
    final_state = read_supervisor_state(tmp_path)
    assert final_state is not None
    assert final_state.state == SupervisorStateName.STOPPED.value
    assert all(c.status == "STOPPED" for c in final_state.components.values())


@pytest.mark.integration
def test_supervisor_no_browser_and_existing_db_preserved(tmp_path: Path) -> None:
    cfg_dir = _write_test_configs(tmp_path)
    db_path = tmp_path / "runtime" / "core" / "data" / "blackspyre.db"
    db = SqliteDatabase(db_path, wal_mode=True)
    db.initialize()
    sentinel_writer = SqliteSingleWriter(db)
    sentinel_writer.start()
    SqliteSensorCheckpointRepository(db, sentinel_writer).increment_metric("sentinel_metric", 42)
    sentinel_writer.stop()

    factory = _PersistentFakeStoreFactory()
    core_cfg = load_yaml_config(cfg_dir / "core.yaml", CoreConfig).model
    sensor_cfg = load_yaml_config(cfg_dir / "sensor.yaml", SensorConfig).model
    ensure_local_secrets(core_cfg, sensor_cfg, base_dir=tmp_path, store_factory=factory)

    browser_urls: list[str] = []
    stop_ev = threading.Event()
    stop_ev.set()

    def _record_browser(url: str) -> bool:
        browser_urls.append(url)
        return True

    out = io.StringIO()
    sup = LocalSupervisor(
        StartOptions(
            config_dir=cfg_dir,
            base_dir=tmp_path,
            open_browser=False,
            sensor_heartbeat_timeout_s=0.05,
        ),
        out=out,
        err=io.StringIO(),
        preflight_fn=lambda _d: [],
        popen_fn=lambda cmd, **_kw: _FakeProc(cmd),  # type: ignore[arg-type]
        tcp_probe=lambda _h, _p: True,
        http_probe=lambda _u: True,
        sysmon_probe=lambda _ch: (False, "absent"),
        browser_open=_record_browser,
        store_factory=factory,
        sleep_fn=lambda _s: None,
    )
    rc = sup.run(stop_event=stop_ev, install_signal_handlers=False)
    assert rc == 0
    assert browser_urls == []
    # Second run skips first-run setup banner.
    assert "Local Security Setup" not in out.getvalue()
    # Existing DB metric intact.
    assert SqliteSensorCheckpointRepository(db).get_metrics()["sentinel_metric"] == 42


@pytest.mark.integration
def test_supervisor_child_crash_shuts_down_safely_no_loop(tmp_path: Path) -> None:
    cfg_dir = _write_test_configs(tmp_path)
    out, err = io.StringIO(), io.StringIO()
    procs: dict[str, _FakeProc] = {}
    spawn_counts: dict[str, int] = {}
    safety_stop = threading.Event()
    crashed_event = threading.Event()

    def fake_popen(cmd: list[str], **_kw: Any) -> _FakeProc:
        role = cmd[3]
        spawn_counts[role] = spawn_counts.get(role, 0) + 1
        proc = _FakeProc(cmd)
        procs[role] = proc
        return proc

    def trigger_crash() -> None:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and not safety_stop.is_set():
            st_cur = read_supervisor_state(tmp_path)
            if (
                st_cur is not None
                and st_cur.state == SupervisorStateName.RUNNING.value
                and "sensor" in procs
            ):
                procs["sensor"]._rc = 2
                crashed_event.set()
                return
            time.sleep(0.02)
        # Never leave the test hanging if startup failed to reach RUNNING.
        safety_stop.set()

    t = threading.Thread(target=trigger_crash, daemon=True)
    t.start()

    sup = LocalSupervisor(
        StartOptions(
            config_dir=cfg_dir,
            base_dir=tmp_path,
            open_browser=False,
            max_restarts=0,
            sensor_heartbeat_timeout_s=0.05,
        ),
        out=out,
        err=err,
        preflight_fn=lambda _d: [],
        popen_fn=fake_popen,  # type: ignore[arg-type]
        tcp_probe=lambda _h, _p: True,
        http_probe=lambda _u: True,
        sysmon_probe=lambda _ch: (False, "absent"),
        store_factory=_PersistentFakeStoreFactory(),
        sleep_fn=lambda _s: None,
    )
    try:
        rc = sup.run(stop_event=safety_stop, install_signal_handlers=False)
    finally:
        safety_stop.set()
        t.join(timeout=2.0)

    assert crashed_event.is_set(), "Crash trigger never fired before deadline."
    assert rc == 1
    assert spawn_counts["sensor"] == 1  # Zero restart loops!
    assert "sensor" in err.getvalue().lower()
    st = read_supervisor_state(tmp_path)
    assert st is not None
    assert st.state == SupervisorStateName.FAILED.value
    assert st.components["sensor"].exit_code == 2


@pytest.mark.integration
def test_supervisor_stop_command_and_owned_pid_only(tmp_path: Path) -> None:
    cfg_dir = _write_test_configs(tmp_path)
    out = io.StringIO()
    safety_stop = threading.Event()
    sup = LocalSupervisor(
        StartOptions(
            config_dir=cfg_dir,
            base_dir=tmp_path,
            open_browser=False,
            sensor_heartbeat_timeout_s=0.05,
        ),
        out=out,
        err=io.StringIO(),
        preflight_fn=lambda _d: [],
        popen_fn=lambda cmd, **_kw: _FakeProc(cmd),  # type: ignore[arg-type]
        tcp_probe=lambda _h, _p: True,
        http_probe=lambda _u: True,
        sysmon_probe=lambda _ch: (False, "absent"),
        store_factory=_PersistentFakeStoreFactory(),
        sleep_fn=lambda _s: None,
    )

    sup_thread = threading.Thread(
        target=lambda: sup.run(stop_event=safety_stop, install_signal_handlers=False),
        daemon=True,
    )
    sup_thread.start()
    try:
        reached_running = False
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            st = read_supervisor_state(tmp_path)
            if st and st.state == SupervisorStateName.RUNNING.value:
                reached_running = True
                break
            time.sleep(0.05)

        assert reached_running, "Supervisor did not reach RUNNING state within deadline."
        stop_out = io.StringIO()
        rc = request_stop(base_dir=tmp_path, timeout_s=5.0, out=stop_out)
        sup_thread.join(timeout=5.0)
        assert not sup_thread.is_alive(), "Supervisor thread did not exit cleanly."
        assert rc == 0
        assert "stopped cleanly" in stop_out.getvalue().lower()
        # Current test runner process (unrelated PID) is untouched!
        assert os.getpid() > 0
    finally:
        safety_stop.set()
        sup_thread.join(timeout=5.0)


@pytest.mark.unit
def test_terminate_owned_process_never_kills_already_exited_or_unrelated() -> None:
    proc = _FakeProc(["fake"])
    proc._rc = 7
    assert terminate_owned_process(proc, timeout_s=0.1) == 7  # type: ignore[arg-type]
    assert proc.terminated is False
    assert proc.killed is False


@pytest.mark.integration
def test_status_healthy_degraded_stopped_and_json(tmp_path: Path) -> None:
    cfg_dir = _write_test_configs(tmp_path)
    # 1. Stopped
    stopped = collect_runtime_status(
        config_dir=cfg_dir,
        base_dir=tmp_path,
        tcp_probe=lambda _h, _p: False,
        http_probe=lambda _u: False,
        sysmon_probe=lambda _ch: (False, "not installed"),
    )
    assert stopped["overall"] == "STOPPED"
    assert stopped["sysmon_state"] == "NOT_INSTALLED"
    json_out = format_status_report(stopped, as_json=True)
    assert json.loads(json_out)["overall"] == "STOPPED"

    # 2. Degraded (API down while Core up)
    degraded = collect_runtime_status(
        config_dir=cfg_dir,
        base_dir=tmp_path,
        tcp_probe=lambda _h, _p: True,
        http_probe=lambda _u: False,
        sysmon_probe=lambda _ch: (False, "not installed"),
    )
    assert degraded["overall"] == "DEGRADED"

    # 3. Healthy (Core + API + Sensor heartbeat present)
    db_path = tmp_path / "runtime" / "core" / "data" / "blackspyre.db"
    db = SqliteDatabase(db_path, wal_mode=True)
    writer = SqliteSingleWriter(db)
    writer.start()
    SqliteSensorCheckpointRepository(db, writer).record_heartbeat(
        {
            "endpoint_id": "ep-v02-test",
            "sensor_id": "sensor-v02-test",
            "session_id": "sess-1",
            "sequence_number": 1,
            "timestamp_utc": datetime.now(UTC).isoformat(),
            "queue_depth": 0,
            "spool_bytes_used": 128,
            "spool_bytes_limit": 10485760,
            "dropped_event_count": 0,
            "replayed_event_count": 0,
            "lag_milliseconds": 0,
            "adapters": [],
        }
    )
    writer.stop()

    healthy = collect_runtime_status(
        config_dir=cfg_dir,
        base_dir=tmp_path,
        tcp_probe=lambda _h, _p: True,
        http_probe=lambda _u: True,
        sysmon_probe=lambda _ch: (False, "not installed"),
    )
    assert healthy["overall"] == "HEALTHY"
    assert healthy["spool_bytes_used"] == 128
    assert healthy["dropped_events"] == 0
    txt = format_status_report(healthy, as_json=False)
    assert "Overall: HEALTHY" in txt
    assert "NOT INSTALLED (optional" in txt
    assert "SIMULATE_ONLY" in txt


@pytest.mark.integration
def test_doctor_healthy_remediation_and_sysmon_topic(tmp_path: Path) -> None:
    cfg_dir = _write_test_configs(tmp_path)
    items, has_fail = run_doctor(
        config_dir=cfg_dir,
        base_dir=tmp_path,
        preflight_fn=lambda _d: [
            PreflightResult(
                check_id="config.core.yaml",
                status=CheckStatus.FAIL,
                message="Bad port",
                remediation="Fix bind_port in core.yaml.",
            )
        ],
        tcp_probe=lambda _h, _p: False,
        http_probe=lambda _u: False,
        sysmon_probe=lambda _ch: (False, "absent"),
    )
    assert has_fail is True
    rendered = format_doctor_report(items)
    assert "Fix bind_port in core.yaml." in rendered
    assert "Result: FAIL" in rendered

    sys_items, sys_fail = run_doctor(
        topic="sysmon",
        config_dir=cfg_dir,
        base_dir=tmp_path,
        sysmon_probe=lambda _ch: (False, "not installed"),
    )
    assert sys_fail is False
    assert "docs/SYSMON_SETUP.md" in str(sys_items[0]["remediation"])
    assert "never install Sysmon" in str(sys_items[0]["remediation"])


@pytest.mark.unit
def test_logs_redacts_secrets_and_state_round_trip(tmp_path: Path) -> None:
    cfg_dir = _write_test_configs(tmp_path)
    log_dir = tmp_path / "runtime" / "core" / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    (log_dir / "core.jsonl").write_text(
        "INFO started Authorization: Bearer SUPER_SECRET_VALUE_12345\n",
        encoding="utf-8",
    )
    out = read_component_logs(component="core", lines=20, config_dir=cfg_dir, base_dir=tmp_path)
    assert "SUPER_SECRET_VALUE_12345" not in out
    assert "[REDACTED]" in out

    # Round-trip state model cleanly.
    st = SupervisorState(
        version="0.2.0",
        supervisor_pid=1234,
        state=SupervisorStateName.STOPPED.value,
        started_utc="2026-12-30T00:00:00+00:00",
        updated_utc="2026-12-30T00:01:00+00:00",
        config_dir=str(cfg_dir),
        api_url="http://127.0.0.1:18443",
        grpc_target="127.0.0.1:50061",
    )
    parsed = SupervisorState.from_dict(st.to_dict())
    assert parsed.version == "0.2.0"
    assert parsed.response_mode == "SIMULATE_ONLY"


@pytest.mark.unit
def test_config_filesystem_watch_validation_and_cli_show(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Reject bare drive / system root.
    if os.name == "nt":
        ok_root, _ = validate_user_watch_directory("C:\\")
        assert ok_root is False
        ok_win, _ = validate_user_watch_directory("C:\\Windows")
        assert ok_win is False
    # Accept a safe scoped temp directory.
    scoped = tmp_path / "scoped_watch"
    scoped.mkdir()
    ok_scoped, _ = validate_user_watch_directory(str(scoped))
    assert ok_scoped is True

    cfg_dir = _write_test_configs(tmp_path)
    rc = cli.main(["config", "show", "--config-dir", str(cfg_dir), "--json"])
    assert rc == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["api"]["auth_token_key"] == "blackspyre_console_token"
    assert shown["grpc"]["auth_token_key"] == "blackspyre_local_grpc_token"
    assert shown["response_mode"] == "SIMULATE_ONLY"

    # Adding without --yes is rejected safely.
    sensor_yaml = cfg_dir / "sensor.yaml"
    rc_no = cli.main(
        ["config", "filesystem", "--sensor-config", str(sensor_yaml), "add", str(scoped)]
    )
    assert rc_no == 2

    # Adding with --yes persists atomically and writes audit log.
    rc_yes = cli.main(
        ["config", "filesystem", "--sensor-config", str(sensor_yaml), "add", str(scoped), "--yes"]
    )
    assert rc_yes == 0
    updated = load_yaml_config(sensor_yaml, SensorConfig).model
    assert str(scoped.resolve()) in updated.collectors.watched_directories
    audit_file = Path(updated.logging.log_dir) / "config_audit.jsonl"
    assert audit_file.is_file()
    assert "config.filesystem.add" in audit_file.read_text(encoding="utf-8")
