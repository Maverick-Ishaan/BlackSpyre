"""Local multi-process supervisor orchestrating Core, Sensor, and API.

Preserves strict process and privilege boundaries: Core, Sensor, and API remain
separate OS subprocesses invoked via explicit argument lists (shell=False).
Only owned subprocess handles are tracked and stopped; unrelated processes are
never terminated by name.
"""

from __future__ import annotations

import contextlib
import json
import os
import secrets
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal, TextIO

from blackspyre import __version__
from blackspyre.config.loader import load_yaml_config
from blackspyre.config.models import CoreConfig, PolicyConfig, ScoringConfig, SensorConfig
from blackspyre.core.storage.event_repo import SqliteEventRepository
from blackspyre.core.storage.sensor_repo import SqliteSensorCheckpointRepository
from blackspyre.core.storage.sqlite_db import SqliteDatabase
from blackspyre.domain.errors import BlackSpyreError, ConfigurationError, SecretStoreError
from blackspyre.platform.logging import redact_value
from blackspyre.platform.secret_factory import build_secret_store
from blackspyre.ports.secrets import SecretStore
from blackspyre.sensor.adapters.sysmon import DEFAULT_SYSMON_CHANNEL, probe_sysmon_channel
from blackspyre.tools.preflight import CheckStatus, PreflightResult, run_preflight

ComponentName = Literal["core", "sensor", "api"]
_SECRET_PROVISION_CHECKS = frozenset({"secrets.grpc_token", "secrets.console_token"})
_PORT_CHECK_IDS = frozenset({"ports.api", "ports.grpc"})


class SupervisorStateName(StrEnum):
    STARTING = "STARTING"
    RUNNING = "RUNNING"
    STOPPING = "STOPPING"
    STOPPED = "STOPPED"
    FAILED = "FAILED"


class OverallHealth(StrEnum):
    HEALTHY = "HEALTHY"
    DEGRADED = "DEGRADED"
    STOPPED = "STOPPED"


@dataclass
class ComponentRecord:
    name: ComponentName
    pid: int | None = None
    status: str = "STOPPED"
    started_utc: str | None = None
    stopped_utc: str | None = None
    exit_code: int | None = None
    restarts: int = 0
    log_path: str | None = None
    last_error: str | None = None


@dataclass
class SupervisorState:
    version: str
    supervisor_pid: int
    state: str
    started_utc: str
    updated_utc: str
    config_dir: str
    api_url: str
    grpc_target: str
    response_mode: str = "SIMULATE_ONLY"
    last_error: str | None = None
    components: dict[str, ComponentRecord] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "supervisor_pid": self.supervisor_pid,
            "state": self.state,
            "started_utc": self.started_utc,
            "updated_utc": self.updated_utc,
            "config_dir": self.config_dir,
            "api_url": self.api_url,
            "grpc_target": self.grpc_target,
            "response_mode": self.response_mode,
            "last_error": self.last_error,
            "components": {k: asdict(v) for k, v in self.components.items()},
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> SupervisorState:
        comps: dict[str, ComponentRecord] = {}
        for k, v in dict(raw.get("components", {})).items():
            if isinstance(v, dict) and k in {"core", "sensor", "api"}:
                comp_name: ComponentName = (
                    "core" if k == "core" else ("sensor" if k == "sensor" else "api")
                )
                comps[k] = ComponentRecord(
                    name=comp_name,
                    pid=v.get("pid"),
                    status=str(v.get("status", "STOPPED")),
                    started_utc=v.get("started_utc"),
                    stopped_utc=v.get("stopped_utc"),
                    exit_code=v.get("exit_code"),
                    restarts=int(v.get("restarts", 0)),
                    log_path=v.get("log_path"),
                    last_error=v.get("last_error"),
                )
        return cls(
            version=str(raw.get("version", __version__)),
            supervisor_pid=int(raw.get("supervisor_pid", 0)),
            state=str(raw.get("state", SupervisorStateName.STOPPED.value)),
            started_utc=str(raw.get("started_utc", "")),
            updated_utc=str(raw.get("updated_utc", "")),
            config_dir=str(raw.get("config_dir", "config/default")),
            api_url=str(raw.get("api_url", "")),
            grpc_target=str(raw.get("grpc_target", "")),
            response_mode=str(raw.get("response_mode", "SIMULATE_ONLY")),
            last_error=raw.get("last_error"),
            components=comps,
        )


@dataclass(frozen=True)
class SecretProvisionReport:
    grpc_created: bool
    console_created: bool
    provider_name: str
    grpc_key: str
    console_key: str


@dataclass(frozen=True)
class StartOptions:
    config_dir: Path = Path("config/default")
    base_dir: Path = Path(".")
    app_dir: Path | None = None
    open_browser: bool = True
    emit_bootstrap_stdout: bool = False
    verbose: bool = False
    max_restarts: int = 0
    core_ready_timeout_s: float = 20.0
    sensor_heartbeat_timeout_s: float = 8.0
    api_ready_timeout_s: float = 20.0
    shutdown_timeout_s: float = 5.0
    bootstrap_ttl_s: int = 60
    ui_dist: Path = Path("ui/dist")
    rules_dirs: tuple[Path, ...] = ()
    corr_rules_dirs: tuple[Path, ...] = ()


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _resolve(base_dir: Path, raw: str | Path) -> Path:
    p = Path(raw)
    return p if p.is_absolute() else (base_dir / p).resolve()


def supervisor_dir(base_dir: Path = Path(".")) -> Path:
    return (base_dir / "runtime" / "supervisor").resolve()


def state_file_path(base_dir: Path = Path(".")) -> Path:
    return supervisor_dir(base_dir) / "state.json"


def stop_request_path(base_dir: Path = Path(".")) -> Path:
    return supervisor_dir(base_dir) / "stop.request"


def _write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(path)


def read_supervisor_state(base_dir: Path = Path(".")) -> SupervisorState | None:
    path = state_file_path(base_dir)
    if not path.is_file():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return None
        return SupervisorState.from_dict(raw)
    except (OSError, ValueError):
        return None


def _is_pid_alive(pid: int | None) -> bool:
    if pid is None or pid <= 0:
        return False
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        process_query_limited_information = 0x1000
        still_active = 259
        handle = ctypes.windll.kernel32.OpenProcess(process_query_limited_information, False, pid)
        if not handle:
            return False
        try:
            exit_code = wintypes.DWORD(0)
            ok = ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code))
            return bool(ok) and int(exit_code.value) == still_active
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)
    else:
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError:
            return False


def _tcp_reachable(host: str, port: int, timeout_s: float = 0.25) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout_s)
        return sock.connect_ex((host, port)) == 0


def _http_health_ok(url: str, timeout_s: float = 0.75) -> bool:
    if not url.startswith(("http://127.0.0.1:", "http://localhost:", "http://[::1]:")):
        return False
    try:
        req = urllib.request.Request(url, method="GET")  # noqa: S310 - strictly loopback HTTP
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:  # noqa: S310
            return int(resp.status) == 200
    except (urllib.error.URLError, OSError, ValueError):
        return False


def _popen_creation_flags() -> int:
    if os.name == "nt":
        return int(getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
    return 0


def _send_graceful_stop(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    try:
        if sys.platform == "win32":
            sigbreak = getattr(signal, "CTRL_BREAK_EVENT", None)
            if sigbreak is not None:
                os.kill(proc.pid, sigbreak)
                return
        proc.terminate()
    except OSError:
        pass


def terminate_owned_process(
    proc: subprocess.Popen[bytes],
    *,
    timeout_s: float = 8.0,
) -> int | None:
    """Gracefully stop an owned Popen handle with bounded terminate/kill fallback.

    Never searches for or terminates processes by name.
    """
    existing = proc.poll()
    if existing is not None:
        return existing

    _send_graceful_stop(proc)
    try:
        return proc.wait(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        pass

    try:
        proc.terminate()
        return proc.wait(timeout=max(1.0, timeout_s / 2.0))
    except (subprocess.TimeoutExpired, OSError):
        pass

    try:
        proc.kill()
        return proc.wait(timeout=2.0)
    except (subprocess.TimeoutExpired, OSError):
        return proc.poll()


def initialize_runtime_directories(
    core_cfg: CoreConfig,
    sensor_cfg: SensorConfig,
    *,
    base_dir: Path = Path("."),
) -> list[Path]:
    """Create missing runtime directories without altering existing databases or secrets."""
    dirs = [
        _resolve(base_dir, core_cfg.storage.data_dir),
        _resolve(base_dir, core_cfg.storage.evidence_export_dir),
        _resolve(base_dir, core_cfg.logging.log_dir),
        _resolve(base_dir, core_cfg.secrets.secret_dir),
        _resolve(base_dir, sensor_cfg.spool.spool_dir),
        _resolve(base_dir, sensor_cfg.logging.log_dir),
        _resolve(base_dir, sensor_cfg.secrets.secret_dir),
        supervisor_dir(base_dir) / "logs",
    ]
    created: list[Path] = []
    for d in dirs:
        if not d.exists():
            d.mkdir(parents=True, exist_ok=True)
            created.append(d)
    return created


def ensure_local_secrets(
    core_cfg: CoreConfig,
    sensor_cfg: SensorConfig,
    *,
    base_dir: Path = Path("."),
    rotate_grpc: bool = False,
    rotate_console: bool = False,
    store_factory: Callable[..., SecretStore] | None = None,
) -> SecretProvisionReport:
    """Provision distinct gRPC and console credentials if missing; reuse existing otherwise."""
    grpc_key = core_cfg.grpc.auth_token_key
    console_key = core_cfg.api.auth_token_key
    if grpc_key == console_key:
        raise ConfigurationError(
            "api.auth_token_key and grpc.auth_token_key must be distinct logical secrets."
        )
    if sensor_cfg.transport.auth_token_key != grpc_key:
        raise ConfigurationError(
            "Sensor transport.auth_token_key must match Core grpc.auth_token_key."
        )

    factory = store_factory or build_secret_store
    core_store = factory(core_cfg.secrets, environment=core_cfg.environment, base_dir=base_dir)
    sensor_store = factory(
        sensor_cfg.secrets, environment=sensor_cfg.environment, base_dir=base_dir
    )

    grpc_created = False
    if rotate_grpc or not core_store.exists(grpc_key) or not sensor_store.exists(grpc_key):
        # Reuse existing core secret into sensor store if only sensor copy is missing.
        if not rotate_grpc and core_store.exists(grpc_key) and not sensor_store.exists(grpc_key):
            token = core_store.get_secret(grpc_key)
            sensor_store.set_secret(grpc_key, token)
        else:
            token = secrets.token_urlsafe(32)
            core_store.set_secret(grpc_key, token)
            sensor_store.set_secret(grpc_key, token)
            grpc_created = True

    console_created = False
    if rotate_console or not core_store.exists(console_key):
        console_token = secrets.token_urlsafe(32)
        if rotate_console and core_store.exists(console_key):
            core_store.rotate_secret(console_key, console_token)
        else:
            core_store.set_secret(console_key, console_token)
        console_created = True

    return SecretProvisionReport(
        grpc_created=grpc_created,
        console_created=console_created,
        provider_name=core_store.provider_name,
        grpc_key=grpc_key,
        console_key=console_key,
    )


def _format_status_line(label: str, value: str, width: int = 24) -> str:
    dots = max(2, width - len(label))
    return f"{label} {'.' * dots} {value}"


def _read_db_summary(core_cfg: CoreConfig, base_dir: Path) -> dict[str, Any]:
    db_path = _resolve(base_dir, core_cfg.storage.data_dir) / core_cfg.storage.sqlite_filename
    if not db_path.is_file():
        return {
            "exists": False,
            "path": str(db_path),
            "journal_mode": None,
            "event_count": 0,
            "size_bytes": 0,
            "latest_heartbeat": None,
            "healthy": False,
        }
    try:
        db = SqliteDatabase(db_path, wal_mode=core_cfg.storage.wal_mode)
        journal_mode = db.journal_mode()
        ev_repo = SqliteEventRepository(db)
        sensor_repo = SqliteSensorCheckpointRepository(db)
        event_count = ev_repo.count()
        heartbeats = list(sensor_repo.list_latest_heartbeats(limit=1))
        latest_hb = heartbeats[0] if heartbeats else None
        return {
            "exists": True,
            "path": str(db_path),
            "journal_mode": journal_mode,
            "event_count": event_count,
            "size_bytes": db_path.stat().st_size,
            "latest_heartbeat": latest_hb,
            "healthy": journal_mode.lower() in {"wal", "delete", "memory", "persist"},
        }
    except Exception as exc:
        return {
            "exists": True,
            "path": str(db_path),
            "journal_mode": None,
            "event_count": 0,
            "size_bytes": db_path.stat().st_size if db_path.exists() else 0,
            "latest_heartbeat": None,
            "healthy": False,
            "error": str(exc),
        }


def _default_component_command(
    component: ComponentName,
    *,
    config_dir: Path,
    options: StartOptions,
) -> list[str]:
    cfg_dir = config_dir.resolve()
    core_yaml = str(cfg_dir / "core.yaml")
    sensor_yaml = str(cfg_dir / "sensor.yaml")
    scoring_yaml = str(cfg_dir / "scoring.yaml")

    if component == "core":
        cmd = [sys.executable, "-m", "blackspyre.tools.cli", "core", "--config", core_yaml]
        for rd in options.rules_dirs:
            cmd.extend(["--rules-dir", str(rd)])
        for crd in options.corr_rules_dirs:
            cmd.extend(["--corr-rules-dir", str(crd)])
        return cmd
    if component == "sensor":
        return [sys.executable, "-m", "blackspyre.tools.cli", "sensor", "--config", sensor_yaml]
    cmd = [
        sys.executable,
        "-m",
        "blackspyre.tools.cli",
        "api",
        "--config",
        core_yaml,
        "--scoring-config",
        scoring_yaml,
        "--ui-dist",
        str(options.ui_dist),
        "--bootstrap-stdin",
        "--bootstrap-ttl",
        str(options.bootstrap_ttl_s),
    ]
    for rd in options.rules_dirs:
        cmd.extend(["--rules-dir", str(rd)])
    for crd in options.corr_rules_dirs:
        cmd.extend(["--corr-rules-dir", str(crd)])
    return cmd


class LocalSupervisor:
    """Supervises Core, Sensor, and API subprocesses without collapsing boundaries."""

    def __init__(
        self,
        options: StartOptions,
        *,
        out: TextIO = sys.stdout,
        err: TextIO = sys.stderr,
        preflight_fn: Callable[[Path], list[PreflightResult]] = run_preflight,
        command_builder: Callable[[ComponentName, Path, StartOptions], list[str]] | None = None,
        popen_fn: Callable[..., subprocess.Popen[bytes]] = subprocess.Popen,
        tcp_probe: Callable[[str, int], bool] = _tcp_reachable,
        http_probe: Callable[[str], bool] = _http_health_ok,
        sysmon_probe: Callable[[str], tuple[bool, str]] = probe_sysmon_channel,
        browser_open: Callable[[str], bool] = webbrowser.open,
        store_factory: Callable[..., SecretStore] | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self._opts = options
        self._out = out
        self._err = err
        self._preflight_fn = preflight_fn
        self._command_builder = command_builder or (
            lambda name, cdir, opt: _default_component_command(name, config_dir=cdir, options=opt)
        )
        self._popen_fn = popen_fn
        self._tcp_probe = tcp_probe
        self._http_probe = http_probe
        self._sysmon_probe = sysmon_probe
        self._browser_open = browser_open
        self._store_factory = store_factory
        self._sleep_fn = sleep_fn
        self._procs: dict[ComponentName, subprocess.Popen[bytes]] = {}
        self._log_handles: dict[ComponentName, TextIO] = {}
        self._state: SupervisorState | None = None
        self._max_restarts = max(0, min(options.max_restarts, 3))

    def _emit(self, line: str) -> None:
        self._out.write(line + "\n")
        self._out.flush()

    def _emit_err(self, line: str) -> None:
        self._err.write(line + "\n")
        self._err.flush()

    def _save_state(self) -> None:
        if self._state is None:
            return
        self._state.updated_utc = _utc_now_iso()
        _write_json_atomic(state_file_path(self._opts.base_dir), self._state.to_dict())

    def _check_existing_instance(self) -> str | None:
        prev = read_supervisor_state(self._opts.base_dir)
        if prev is None:
            return None
        if prev.state in {
            SupervisorStateName.STARTING.value,
            SupervisorStateName.RUNNING.value,
            SupervisorStateName.STOPPING.value,
        } and _is_pid_alive(prev.supervisor_pid):
            return (
                f"BlackSpyre appears to already be running (supervisor PID {prev.supervisor_pid}). "
                "Use `blackspyre status` or `blackspyre stop` first."
            )
        return None

    def _is_first_run(self, core_cfg: CoreConfig, sensor_cfg: SensorConfig) -> bool:
        db_path = (
            _resolve(self._opts.base_dir, core_cfg.storage.data_dir)
            / core_cfg.storage.sqlite_filename
        )
        if not db_path.is_file():
            return True
        factory = self._store_factory or build_secret_store
        try:
            store = factory(
                core_cfg.secrets,
                environment=core_cfg.environment,
                base_dir=self._opts.base_dir,
            )
            return not (
                store.exists(core_cfg.grpc.auth_token_key)
                and store.exists(core_cfg.api.auth_token_key)
            )
        except SecretStoreError:
            return True

    def _spawn(
        self,
        name: ComponentName,
        *,
        bootstrap_code: str | None = None,
    ) -> subprocess.Popen[bytes]:
        cmd = self._command_builder(name, self._opts.config_dir, self._opts)
        log_dir = supervisor_dir(self._opts.base_dir) / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        log_path = log_dir / f"{name}.log"

        stdout_target: int | TextIO
        stderr_target: int | TextIO
        if self._opts.verbose:
            stdout_target = self._out
            stderr_target = self._err
        else:
            fh = log_path.open("a", encoding="utf-8")
            self._close_log_handle(name)
            self._log_handles[name] = fh
            stdout_target = fh
            stderr_target = fh

        stdin_pipe = subprocess.PIPE if bootstrap_code is not None else subprocess.DEVNULL
        child_cwd = (self._opts.app_dir or self._opts.base_dir).resolve()
        # Explicit argv list only; shell=False strictly enforced.
        proc = self._popen_fn(
            cmd,
            cwd=str(child_cwd),
            stdin=stdin_pipe,
            stdout=stdout_target,
            stderr=stderr_target,
            creationflags=_popen_creation_flags(),
        )
        if bootstrap_code is not None and proc.stdin is not None:
            try:
                proc.stdin.write((bootstrap_code + "\n").encode("utf-8"))
                proc.stdin.flush()
            finally:
                proc.stdin.close()

        self._procs[name] = proc
        if self._state is not None:
            rec = self._state.components.setdefault(name, ComponentRecord(name=name))
            rec.pid = proc.pid
            rec.status = "STARTING"
            rec.started_utc = _utc_now_iso()
            rec.stopped_utc = None
            rec.exit_code = None
            rec.log_path = str(log_path)
            rec.last_error = None
            self._save_state()
        return proc

    def _close_log_handle(self, name: ComponentName) -> None:
        fh = self._log_handles.pop(name, None)
        if fh is not None:
            try:
                fh.flush()
                fh.close()
            except OSError:
                pass

    def _wait_for_port(
        self,
        proc: subprocess.Popen[bytes],
        host: str,
        port: int,
        timeout_s: float,
    ) -> bool:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                return False
            if self._tcp_probe(host, port):
                return True
            self._sleep_fn(0.15)
        return False

    def _wait_for_http(
        self,
        proc: subprocess.Popen[bytes],
        health_url: str,
        timeout_s: float,
    ) -> bool:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                return False
            if self._http_probe(health_url):
                return True
            self._sleep_fn(0.15)
        return False

    def _wait_for_sensor_heartbeat(
        self,
        proc: subprocess.Popen[bytes],
        core_cfg: CoreConfig,
        since_iso: str,
        timeout_s: float,
    ) -> bool:
        db_path = (
            _resolve(self._opts.base_dir, core_cfg.storage.data_dir)
            / core_cfg.storage.sqlite_filename
        )
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                return False
            if db_path.is_file():
                try:
                    db = SqliteDatabase(db_path, wal_mode=core_cfg.storage.wal_mode)
                    hbs = SqliteSensorCheckpointRepository(db).list_latest_heartbeats(limit=1)
                    if hbs and str(hbs[0].get("received_utc", "")) >= since_iso:
                        return True
                except Exception:
                    self._sleep_fn(0.25)
                    continue
            self._sleep_fn(0.25)
        return False

    def _stop_component(self, name: ComponentName) -> None:
        proc = self._procs.get(name)
        if proc is None:
            self._close_log_handle(name)
            return
        code = terminate_owned_process(proc, timeout_s=self._opts.shutdown_timeout_s)
        self._close_log_handle(name)
        if self._state is not None and name in self._state.components:
            rec = self._state.components[name]
            rec.status = "STOPPED"
            rec.stopped_utc = _utc_now_iso()
            rec.exit_code = code
            self._save_state()

    def shutdown_all(
        self, *, final_state: SupervisorStateName = SupervisorStateName.STOPPED
    ) -> int:
        """Stop owned child processes strictly in reverse dependency order."""
        if self._state is not None:
            self._state.state = SupervisorStateName.STOPPING.value
            self._save_state()

        # Coordinated order: API -> Sensor -> Core (flushing spool & checkpointing DB cleanly).
        stop_order: tuple[ComponentName, ...] = ("api", "sensor", "core")
        for name in stop_order:
            self._stop_component(name)

        still_alive = [n for n, p in self._procs.items() if p.poll() is None]
        if self._state is not None:
            self._state.state = (
                SupervisorStateName.FAILED.value if still_alive else final_state.value
            )
            if still_alive:
                self._state.last_error = f"Owned processes failed to exit: {still_alive}"
            self._save_state()

        stop_file = stop_request_path(self._opts.base_dir)
        if stop_file.exists():
            with contextlib.suppress(OSError):
                stop_file.unlink()
        return 1 if still_alive else 0

    def run(
        self,
        *,
        stop_event: threading.Event | None = None,
        install_signal_handlers: bool = True,
    ) -> int:
        """Execute full BlackSpyre local startup, supervision, and coordinated shutdown."""
        ev = stop_event or threading.Event()
        if install_signal_handlers:

            def _handle_stop(_signum: int, _frame: Any) -> None:
                ev.set()

            signal.signal(signal.SIGINT, _handle_stop)
            signal.signal(signal.SIGTERM, _handle_stop)
            sigbreak = getattr(signal, "SIGBREAK", None)
            if sigbreak is not None:
                signal.signal(sigbreak, _handle_stop)

        # Clean up stale stop flag before starting.
        req_file = stop_request_path(self._opts.base_dir)
        if req_file.exists():
            with contextlib.suppress(OSError):
                req_file.unlink()

        dup_err = self._check_existing_instance()
        if dup_err is not None:
            self._emit_err(f"ERROR: {dup_err}")
            return 1

        self._emit(f"\nBlackSpyre v{__version__}\n")

        # 1. Load & validate configuration.
        try:
            core_cfg = load_yaml_config(self._opts.config_dir / "core.yaml", CoreConfig).model
            sensor_cfg = load_yaml_config(self._opts.config_dir / "sensor.yaml", SensorConfig).model
            load_yaml_config(self._opts.config_dir / "scoring.yaml", ScoringConfig)
            policy_cfg = load_yaml_config(self._opts.config_dir / "policy.yaml", PolicyConfig).model
        except ConfigurationError as exc:
            self._emit(_format_status_line("Preflight", "FAIL"))
            self._emit_err(f"Configuration error: {exc}")
            return 1

        # 2. Preflight checks.
        results = self._preflight_fn(self._opts.config_dir)
        blocking = [
            r
            for r in results
            if r.status == CheckStatus.FAIL and r.check_id not in _SECRET_PROVISION_CHECKS
        ]
        port_warnings = [
            r for r in results if r.status == CheckStatus.WARN and r.check_id in _PORT_CHECK_IDS
        ]
        if blocking or port_warnings:
            self._emit(_format_status_line("Preflight", "FAIL"))
            for r in blocking + port_warnings:
                self._emit_err(f"  ✗ {r.check_id}: {r.message}")
                if r.remediation:
                    self._emit_err(f"    Remediation: {r.remediation}")
            return 1
        self._emit(_format_status_line("Preflight", "PASS"))

        first_run = self._is_first_run(core_cfg, sensor_cfg)
        if first_run:
            self._emit("\nLocal Security Setup")
            self._emit("-" * 20)

        # 3. Runtime directories.
        initialize_runtime_directories(core_cfg, sensor_cfg, base_dir=self._opts.base_dir)
        if first_run:
            self._emit("✓ Runtime directories")

        # 4. Provision missing required local secrets (distinct gRPC & console keys).
        try:
            sec_report = ensure_local_secrets(
                core_cfg,
                sensor_cfg,
                base_dir=self._opts.base_dir,
                store_factory=self._store_factory,
            )
        except (BlackSpyreError, OSError) as exc:
            self._emit(_format_status_line("Secrets", "FAIL"))
            self._emit_err(f"Secret provisioning failed: {exc}")
            return 1

        if first_run:
            self._emit(f"✓ Secret store ({sec_report.provider_name})")
            self._emit(
                f"✓ Core credential ({'generated' if sec_report.grpc_created else 'reused'})"
            )
            self._emit(
                f"✓ Console credential ({'generated' if sec_report.console_created else 'reused'})"
            )
            self._emit("✓ Local database ready")
            self._emit("✓ Configuration validated\n")

        self._emit(_format_status_line("Secrets", "READY"))

        api_url = f"http://{core_cfg.api.bind_host}:{core_cfg.api.bind_port}"
        api_health_url = f"{api_url}/api/v1/health"
        grpc_target = f"{core_cfg.grpc.bind_host}:{core_cfg.grpc.bind_port}"
        response_mode = (
            "SIMULATE_ONLY" if policy_cfg.default_mode == "SIMULATE" else policy_cfg.default_mode
        )

        now_iso = _utc_now_iso()
        self._state = SupervisorState(
            version=__version__,
            supervisor_pid=os.getpid(),
            state=SupervisorStateName.STARTING.value,
            started_utc=now_iso,
            updated_utc=now_iso,
            config_dir=str(self._opts.config_dir.resolve()),
            api_url=api_url,
            grpc_target=grpc_target,
            response_mode=response_mode,
            components={
                "core": ComponentRecord(name="core"),
                "sensor": ComponentRecord(name="sensor"),
                "api": ComponentRecord(name="api"),
            },
        )
        self._save_state()

        try:
            # 5. Start Core and wait for gRPC port readiness.
            core_proc = self._spawn("core")
            if not self._wait_for_port(
                core_proc,
                core_cfg.grpc.bind_host,
                core_cfg.grpc.bind_port,
                self._opts.core_ready_timeout_s,
            ):
                self._emit(_format_status_line("Core", "FAILED"))
                self._emit_err(
                    f"Core failed to become ready on {grpc_target}. "
                    f"Check log: {self._state.components['core'].log_path}"
                )
                self.shutdown_all(final_state=SupervisorStateName.FAILED)
                return 1
            self._state.components["core"].status = "HEALTHY"
            self._save_state()
            self._emit(_format_status_line("Core", "HEALTHY"))

            # 6. Start Sensor and wait for initial heartbeat (honest degraded if delayed).
            hb_since = _utc_now_iso()
            sensor_proc = self._spawn("sensor")
            hb_ok = self._wait_for_sensor_heartbeat(
                sensor_proc,
                core_cfg,
                hb_since,
                self._opts.sensor_heartbeat_timeout_s,
            )
            if sensor_proc.poll() is not None:
                self._emit(_format_status_line("Sensor", "FAILED"))
                self._emit_err(
                    f"Sensor exited prematurely (code={sensor_proc.returncode}). "
                    f"Check log: {self._state.components['sensor'].log_path}"
                )
                self.shutdown_all(final_state=SupervisorStateName.FAILED)
                return 1
            self._state.components["sensor"].status = "HEALTHY" if hb_ok else "STARTING"
            self._save_state()
            self._emit(_format_status_line("Sensor", "HEALTHY" if hb_ok else "STARTED"))

            # 7. Start API with ephemeral one-time bootstrap code delivered via stdin pipe.
            bootstrap_code = secrets.token_urlsafe(32)
            api_proc = self._spawn("api", bootstrap_code=bootstrap_code)
            if not self._wait_for_http(api_proc, api_health_url, self._opts.api_ready_timeout_s):
                self._emit(_format_status_line("API", "FAILED"))
                self._emit_err(
                    f"API failed to become healthy at {api_health_url}. "
                    f"Check log: {self._state.components['api'].log_path}"
                )
                self.shutdown_all(final_state=SupervisorStateName.FAILED)
                return 1
            self._state.components["api"].status = "HEALTHY"
            self._state.state = SupervisorStateName.RUNNING.value
            self._save_state()
            self._emit(_format_status_line("API", "HEALTHY"))

            # 8. Telemetry & Sysmon summary.
            self._emit(_format_status_line("Telemetry", "STREAMING" if hb_ok else "CONNECTING"))
            sysmon_ok, _sysmon_msg = self._sysmon_probe(sensor_cfg.collectors.sysmon_channel)
            if sysmon_ok:
                self._emit(_format_status_line("Sysmon", "HEALTHY"))
            else:
                self._emit(_format_status_line("Sysmon", "NOT INSTALLED (optional)"))

            self._emit(f"\nSOC Console:\n{api_url}")
            self._emit(f"\nMode:\n{response_mode}")

            # 9. Emit one-time bootstrap URL to native shell pipe or open default browser.
            launch_url = f"{api_url}/#bootstrap={bootstrap_code}"
            if self._opts.emit_bootstrap_stdout:
                if core_cfg.api.bind_host not in {"127.0.0.1", "localhost", "::1"}:
                    self._emit_err("Refusing to emit bootstrap URL for non-loopback API bind.")
                    self.shutdown_all(final_state=SupervisorStateName.FAILED)
                    return 1
                self._emit(f"BLACKSPYRE_BOOTSTRAP_URL={launch_url}")
            elif self._opts.open_browser:
                try:
                    self._browser_open(launch_url)
                except Exception:
                    self._emit_err(
                        "Note: Unable to launch default browser automatically. "
                        f"Open {api_url} manually."
                    )

            self._emit("\nPress Ctrl+C to stop BlackSpyre.")

            # 10. Supervise owned children with bounded crash policy.
            exit_rc = self._supervise_loop(ev, core_cfg)
            self.shutdown_all(
                final_state=(
                    SupervisorStateName.STOPPED if exit_rc == 0 else SupervisorStateName.FAILED
                )
            )
            self._emit("BlackSpyre stopped cleanly.")
            return exit_rc
        except KeyboardInterrupt:
            self.shutdown_all(final_state=SupervisorStateName.STOPPED)
            self._emit("BlackSpyre stopped cleanly.")
            return 0
        except Exception as exc:
            self._emit_err(f"Supervisor error: {exc}")
            self.shutdown_all(final_state=SupervisorStateName.FAILED)
            return 1

    def _supervise_loop(self, stop_event: threading.Event, core_cfg: CoreConfig) -> int:
        req_file = stop_request_path(self._opts.base_dir)
        while not stop_event.is_set():
            if req_file.is_file():
                self._emit("\nShutdown requested via `blackspyre stop`.")
                return 0

            watch_order: tuple[ComponentName, ...] = ("core", "sensor", "api")
            for name in watch_order:
                proc = self._procs.get(name)
                if proc is None:
                    continue
                rc = proc.poll()
                if rc is None:
                    continue

                if self._state is None:
                    return 1
                rec = self._state.components[name]
                rec.exit_code = rc
                rec.last_error = f"Exited unexpectedly with code {rc}."
                rec.status = "FAILED"
                self._save_state()

                if rec.restarts < self._max_restarts:
                    rec.restarts += 1
                    self._emit_err(
                        f"Component '{name}' exited (code={rc}); "
                        f"attempting bounded restart {rec.restarts}/{self._max_restarts}."
                    )
                    new_proc = self._spawn(name)
                    ready = True
                    if name == "core":
                        ready = self._wait_for_port(
                            new_proc,
                            core_cfg.grpc.bind_host,
                            core_cfg.grpc.bind_port,
                            self._opts.core_ready_timeout_s,
                        )
                    elif name == "api":
                        ready = self._wait_for_http(
                            new_proc,
                            f"{self._state.api_url}/api/v1/health",
                            self._opts.api_ready_timeout_s,
                        )
                    if ready and new_proc.poll() is None:
                        rec.status = "HEALTHY"
                        self._save_state()
                        continue
                    self._emit_err(f"Component '{name}' restart failed readiness check.")

                self._emit_err(
                    f"\nComponent '{name}' exited unexpectedly (code={rc}). "
                    f"Logs preserved at: {rec.log_path}"
                )
                self._state.last_error = f"{name} exited unexpectedly (code={rc})"
                self._save_state()
                return 1

            stop_event.wait(0.3)
        return 0


def request_stop(
    *,
    base_dir: Path = Path("."),
    timeout_s: float = 15.0,
    out: TextIO = sys.stdout,
) -> int:
    """Request coordinated shutdown of the active local supervisor."""
    state = read_supervisor_state(base_dir)
    if state is None:
        out.write("BlackSpyre is not running (no supervisor state found).\n")
        return 0

    if not _is_pid_alive(state.supervisor_pid):
        state.state = SupervisorStateName.STOPPED.value
        state.updated_utc = _utc_now_iso()
        for rec in state.components.values():
            if not _is_pid_alive(rec.pid):
                rec.status = "STOPPED"
        _write_json_atomic(state_file_path(base_dir), state.to_dict())
        req_file = stop_request_path(base_dir)
        if req_file.exists():
            req_file.unlink()
        out.write("BlackSpyre supervisor is already stopped (stale state cleaned).\n")
        return 0

    req_file = stop_request_path(base_dir)
    req_file.parent.mkdir(parents=True, exist_ok=True)
    req_file.write_text(_utc_now_iso() + "\n", encoding="utf-8")

    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if not _is_pid_alive(state.supervisor_pid):
            out.write("BlackSpyre stopped cleanly.\n")
            return 0
        latest = read_supervisor_state(base_dir)
        if latest and latest.state == SupervisorStateName.STOPPED.value:
            out.write("BlackSpyre stopped cleanly.\n")
            return 0
        time.sleep(0.2)

    out.write(
        f"Timed out waiting for supervisor PID {state.supervisor_pid} to finish stopping. "
        "Run `blackspyre status` to inspect component state.\n"
    )
    return 1


def collect_runtime_status(
    *,
    config_dir: Path = Path("config/default"),
    base_dir: Path = Path("."),
    tcp_probe: Callable[[str, int], bool] = _tcp_reachable,
    http_probe: Callable[[str], bool] = _http_health_ok,
    sysmon_probe: Callable[[str], tuple[bool, str]] = probe_sysmon_channel,
) -> dict[str, Any]:
    """Build honest human/JSON status snapshot for local BlackSpyre deployment."""
    core_cfg = load_yaml_config(config_dir / "core.yaml", CoreConfig).model
    sensor_cfg = load_yaml_config(config_dir / "sensor.yaml", SensorConfig).model
    policy_cfg = load_yaml_config(config_dir / "policy.yaml", PolicyConfig).model

    state = read_supervisor_state(base_dir)
    sup_alive = bool(state is not None and _is_pid_alive(state.supervisor_pid))
    grpc_ok = tcp_probe(core_cfg.grpc.bind_host, core_cfg.grpc.bind_port)
    api_url = f"http://{core_cfg.api.bind_host}:{core_cfg.api.bind_port}"
    api_ok = http_probe(f"{api_url}/api/v1/health")

    db_info = _read_db_summary(core_cfg, base_dir)
    hb = db_info.get("latest_heartbeat")
    sysmon_ok, sysmon_msg = sysmon_probe(sensor_cfg.collectors.sysmon_channel)
    sysmon_state = "HEALTHY" if sysmon_ok else "NOT_INSTALLED"

    comp_states: dict[str, dict[str, Any]] = {}
    for name in ("core", "sensor", "api"):
        rec = state.components.get(name) if state else None
        pid = rec.pid if rec else None
        pid_alive = _is_pid_alive(pid) if sup_alive else False
        if name == "core":
            status_label = "HEALTHY" if grpc_ok else ("DEGRADED" if pid_alive else "STOPPED")
        elif name == "api":
            status_label = "HEALTHY" if api_ok else ("DEGRADED" if pid_alive else "STOPPED")
        else:
            if pid_alive or (hb is not None and grpc_ok):
                status_label = "HEALTHY" if hb is not None else "DEGRADED"
            else:
                status_label = "STOPPED"
        comp_states[name] = {
            "status": status_label,
            "pid": pid if pid_alive else None,
            "restarts": rec.restarts if rec else 0,
            "exit_code": rec.exit_code if rec else None,
            "log_path": rec.log_path if rec else None,
        }

    running_any = (
        grpc_ok
        or api_ok
        or sup_alive
        or any(v["status"] in {"HEALTHY", "DEGRADED"} for v in comp_states.values())
    )
    if not running_any:
        overall = OverallHealth.STOPPED.value
    elif (
        comp_states["core"]["status"] == "HEALTHY"
        and comp_states["api"]["status"] == "HEALTHY"
        and comp_states["sensor"]["status"] == "HEALTHY"
        and (not db_info["exists"] or db_info["healthy"])
    ):
        overall = OverallHealth.HEALTHY.value
    else:
        overall = OverallHealth.DEGRADED.value

    spool_dir = _resolve(base_dir, sensor_cfg.spool.spool_dir)
    fs_dirs = list(sensor_cfg.collectors.watched_directories)
    return {
        "version": __version__,
        "overall": overall,
        "supervisor_running": sup_alive,
        "supervisor_pid": state.supervisor_pid if sup_alive and state else None,
        "response_mode": (
            "SIMULATE_ONLY" if policy_cfg.default_mode == "SIMULATE" else policy_cfg.default_mode
        ),
        "api_url": api_url,
        "api_reachable": api_ok,
        "grpc_target": f"{core_cfg.grpc.bind_host}:{core_cfg.grpc.bind_port}",
        "grpc_reachable": grpc_ok,
        "components": comp_states,
        "latest_heartbeat": hb,
        "queue_depth": int(hb["queue_depth"]) if hb else 0,
        "spool_bytes_used": int(hb["spool_bytes_used"]) if hb else 0,
        "spool_bytes_limit": int(hb["spool_bytes_limit"]) if hb else sensor_cfg.spool.max_bytes,
        "dropped_events": int(hb["dropped_event_count"]) if hb else 0,
        "spool_dir": str(spool_dir),
        "sysmon_state": sysmon_state,
        "sysmon_detail": sysmon_msg,
        "filesystem": {
            "enabled": sensor_cfg.collectors.enable_filesystem,
            "watched_directories": fs_dirs,
            "state": (
                "DISABLED"
                if not sensor_cfg.collectors.enable_filesystem
                else ("ACTIVE" if fs_dirs else "NO_DIRECTORIES_CONFIGURED")
            ),
        },
        "database": {
            "exists": db_info["exists"],
            "healthy": db_info["healthy"],
            "journal_mode": db_info["journal_mode"],
            "event_count": db_info["event_count"],
            "size_bytes": db_info["size_bytes"],
            "path": db_info["path"],
        },
    }


def format_status_report(snapshot: dict[str, Any], *, as_json: bool = False) -> str:
    if as_json:
        return json.dumps(snapshot, indent=2)
    comps = snapshot["components"]
    db = snapshot["database"]
    fs = snapshot["filesystem"]
    hb = snapshot["latest_heartbeat"]
    sysmon_label = (
        "HEALTHY"
        if snapshot["sysmon_state"] == "HEALTHY"
        else "NOT INSTALLED (optional — reduced process/network visibility)"
    )
    lines = [
        f"BlackSpyre v{snapshot['version']}",
        f"Overall: {snapshot['overall']}",
        "",
        _format_status_line("Core", f"{comps['core']['status']} ({snapshot['grpc_target']})"),
        _format_status_line("Sensor", comps["sensor"]["status"]),
        _format_status_line("API", f"{comps['api']['status']} ({snapshot['api_url']})"),
        _format_status_line("Latest heartbeat", str(hb["received_utc"]) if hb else "NONE"),
        _format_status_line("Queue depth", str(snapshot["queue_depth"])),
        _format_status_line(
            "Spool usage",
            f"{snapshot['spool_bytes_used']} / {snapshot['spool_bytes_limit']} bytes",
        ),
        _format_status_line("Dropped events", str(snapshot["dropped_events"])),
        _format_status_line("Sysmon", sysmon_label),
        _format_status_line(
            "Filesystem watch",
            f"{fs['state']} ({len(fs['watched_directories'])} directories)",
        ),
        _format_status_line(
            "Database",
            (
                f"{'HEALTHY' if db['healthy'] else 'UNHEALTHY'} "
                f"(journal={db['journal_mode']}, events={db['event_count']})"
                if db["exists"]
                else "NOT INITIALIZED"
            ),
        ),
        _format_status_line("Response mode", str(snapshot["response_mode"])),
    ]
    return "\n".join(lines)


def run_doctor(
    *,
    topic: str | None = None,
    config_dir: Path = Path("config/default"),
    base_dir: Path = Path("."),
    preflight_fn: Callable[[Path], list[PreflightResult]] = run_preflight,
    sysmon_probe: Callable[[str], tuple[bool, str]] = probe_sysmon_channel,
    tcp_probe: Callable[[str, int], bool] = _tcp_reachable,
    http_probe: Callable[[str], bool] = _http_health_ok,
) -> tuple[list[dict[str, Any]], bool]:
    """Run user-friendly diagnostic checks with concrete remediation hints."""
    items: list[dict[str, Any]] = []

    if topic == "sysmon":
        sensor_cfg = load_yaml_config(config_dir / "sensor.yaml", SensorConfig).model
        ch = sensor_cfg.collectors.sysmon_channel or DEFAULT_SYSMON_CHANNEL
        ok, msg = sysmon_probe(ch)
        items.append(
            {
                "check_id": "telemetry.sysmon",
                "status": "PASS" if ok else "WARN",
                "title": "Sysmon",
                "message": (
                    f"Sysmon channel '{ch}' is active and readable."
                    if ok
                    else (
                        "Sysmon not installed or inaccessible. BlackSpyre is operational "
                        "with reduced process/network visibility."
                    )
                ),
                "detail": msg,
                "remediation": (
                    None
                    if ok
                    else (
                        "See docs/SYSMON_SETUP.md to install Sysmon manually with "
                        "config/sysmon/blackspyre-sysmon.xml and grant read ACL to "
                        "'Event Log Readers'. BlackSpyre will never install Sysmon or "
                        "elevate privileges automatically."
                    )
                ),
            }
        )
        return items, False

    pre = preflight_fn(config_dir)
    for r in pre:
        items.append(
            {
                "check_id": r.check_id,
                "status": r.status.value,
                "title": r.check_id,
                "message": r.message,
                "remediation": r.remediation,
            }
        )

    try:
        status = collect_runtime_status(
            config_dir=config_dir,
            base_dir=base_dir,
            tcp_probe=tcp_probe,
            http_probe=http_probe,
            sysmon_probe=sysmon_probe,
        )
        items.append(
            {
                "check_id": "runtime.api",
                "status": "PASS" if status["api_reachable"] else "WARN",
                "title": "API",
                "message": (
                    f"API reachable at {status['api_url']}."
                    if status["api_reachable"]
                    else f"API is not currently running on {status['api_url']}."
                ),
                "remediation": None if status["api_reachable"] else "Run `blackspyre start`.",
            }
        )
        items.append(
            {
                "check_id": "runtime.grpc",
                "status": "PASS" if status["grpc_reachable"] else "WARN",
                "title": "Core gRPC",
                "message": (
                    f"Core gRPC reachable at {status['grpc_target']}."
                    if status["grpc_reachable"]
                    else f"Core gRPC is not currently running on {status['grpc_target']}."
                ),
                "remediation": None if status["grpc_reachable"] else "Run `blackspyre start`.",
            }
        )
        hb = status["latest_heartbeat"]
        hb_fresh = False
        if hb:
            try:
                hb_dt = datetime.fromisoformat(str(hb["received_utc"]))
                if hb_dt.tzinfo is None:
                    hb_dt = hb_dt.replace(tzinfo=UTC)
                hb_fresh = (datetime.now(UTC) - hb_dt).total_seconds() <= 60.0
            except ValueError:
                hb_fresh = False
        if hb and hb_fresh:
            hb_status = "PASS"
            hb_msg = f"Latest heartbeat received at {hb['received_utc']}."
            hb_rem = None
        elif hb:
            hb_status = "WARN"
            hb_msg = f"Last heartbeat is stale ({hb['received_utc']})."
            hb_rem = "Start BlackSpyre with `blackspyre start` to resume live heartbeats."
        else:
            hb_status = "WARN"
            hb_msg = "No sensor heartbeat recorded yet."
            hb_rem = "Start BlackSpyre with `blackspyre start` and wait a few seconds."
        items.append(
            {
                "check_id": "runtime.sensor_heartbeat",
                "status": hb_status,
                "title": "Sensor heartbeat",
                "message": hb_msg,
                "remediation": hb_rem,
            }
        )
    except ConfigurationError:
        pass

    has_fail = any(i["status"] == "FAIL" for i in items)
    return items, has_fail


def format_doctor_report(items: list[dict[str, Any]], *, as_json: bool = False) -> str:
    if as_json:
        return json.dumps(items, indent=2)
    symbol_map = {"PASS": "✓", "WARN": "⚠", "FAIL": "✗"}
    lines: list[str] = [f"BlackSpyre v{__version__} Doctor", ""]
    for item in items:
        sym = symbol_map.get(str(item["status"]), "·")
        lines.append(f"{sym} {item['title']}: {item['message']}")
        rem = item.get("remediation")
        if rem:
            lines.append(f"  {rem}")
    has_fail = any(i["status"] == "FAIL" for i in items)
    has_warn = any(i["status"] == "WARN" for i in items)
    lines.append("")
    if has_fail:
        lines.append("Result: FAIL — fix the errors above before starting BlackSpyre.")
    elif has_warn:
        lines.append("Result: READY WITH WARNINGS")
    else:
        lines.append("Result: HEALTHY")
    return "\n".join(lines)


def find_edge_executable() -> Path | None:
    """Locate Microsoft Edge for chromeless unprivileged app-window desktop mode."""
    if os.name != "nt":
        return None
    candidates = [
        Path("C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe"),
        Path("C:/Program Files/Microsoft/Edge/Application/msedge.exe"),
    ]
    for path in candidates:
        if path.is_file():
            return path
    return None


def open_desktop_app_window(
    url: str,
    *,
    edge_path: Path | None = None,
    popen_fn: Callable[..., subprocess.Popen[bytes]] = subprocess.Popen,
    fallback_open: Callable[[str], bool] = webbrowser.open,
) -> bool:
    """Open BlackSpyre Protection Center in a chromeless unprivileged app window.

    Restricts launch strictly to loopback URLs and never uses shell=True.
    Falls back to the OS default browser when Edge app mode is unavailable.
    """
    if not url.startswith(("http://127.0.0.1:", "http://localhost:", "http://[::1]:")):
        raise ValueError("Desktop app window may only open loopback BlackSpyre URLs.")
    exe = edge_path if edge_path is not None else find_edge_executable()
    if exe is not None and exe.is_file():
        try:
            popen_fn(
                [str(exe), f"--app={url}", "--window-size=1280,820"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return True
        except OSError:
            pass
    return bool(fallback_open(url))


def read_component_logs(
    *,
    component: str = "all",
    lines: int = 40,
    config_dir: Path = Path("config/default"),
    base_dir: Path = Path("."),
) -> str:
    """Return bounded, redacted tail of local BlackSpyre component logs."""
    core_cfg = load_yaml_config(config_dir / "core.yaml", CoreConfig).model
    sensor_cfg = load_yaml_config(config_dir / "sensor.yaml", SensorConfig).model
    max_lines = max(1, min(lines, 500))

    candidates: dict[str, list[Path]] = {
        "core": [
            _resolve(base_dir, core_cfg.logging.log_dir) / "core.jsonl",
            supervisor_dir(base_dir) / "logs" / "core.log",
        ],
        "sensor": [
            _resolve(base_dir, sensor_cfg.logging.log_dir) / "sensor.jsonl",
            supervisor_dir(base_dir) / "logs" / "sensor.log",
        ],
        "api": [
            supervisor_dir(base_dir) / "logs" / "api.log",
        ],
    }

    targets = ["core", "sensor", "api"] if component == "all" else [component]
    chunks: list[str] = []
    for name in targets:
        found = next((p for p in candidates.get(name, []) if p.is_file()), None)
        if found is None:
            chunks.append(f"=== {name}: (no log file yet) ===")
            continue
        raw_lines = found.read_text(encoding="utf-8", errors="replace").splitlines()
        tail = [str(redact_value(line)) for line in raw_lines[-max_lines:]]
        chunks.append(f"=== {name} ({found}) ===")
        chunks.extend(tail if tail else ["(empty)"])
    return "\n".join(chunks)
