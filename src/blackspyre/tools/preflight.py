"""Read-only BlackSpyre preflight and prerequisite checker (M1 expanded)."""

import json
import socket
import sys
from dataclasses import asdict, dataclass
from enum import StrEnum
from pathlib import Path

from blackspyre.config.loader import load_yaml_config
from blackspyre.config.models import CoreConfig, PolicyConfig, ScoringConfig, SensorConfig
from blackspyre.domain.errors import (
    ConfigurationError,
    SecretStoreError,
    SecretStoreUnavailableError,
)
from blackspyre.platform.paths import check_path_writable_readonly, is_process_elevated
from blackspyre.platform.secrets_dpapi import DpapiSecretStore
from blackspyre.sensor.adapters.filesystem import is_safe_watch_directory
from blackspyre.sensor.adapters.sysmon import probe_sysmon_channel


class CheckStatus(StrEnum):
    PASS = "PASS"  # noqa: S105 - status label, not a password
    WARN = "WARN"
    FAIL = "FAIL"


@dataclass(frozen=True)
class PreflightResult:
    check_id: str
    status: CheckStatus
    message: str
    remediation: str | None = None


def check_python_runtime() -> list[PreflightResult]:
    major, minor = sys.version_info[:2]
    if (major, minor) >= (3, 12):
        return [
            PreflightResult(
                check_id="runtime.python",
                status=CheckStatus.PASS,
                message=f"Python {major}.{minor} meets minimum requirement (>=3.12).",
            )
        ]
    return [
        PreflightResult(
            check_id="runtime.python",
            status=CheckStatus.FAIL,
            message=f"Python {major}.{minor} is below required 3.12.",
            remediation="Install Python 3.12 or newer and recreate the virtual environment.",
        )
    ]


def check_windows_platform() -> list[PreflightResult]:
    if sys.platform == "win32":
        return [
            PreflightResult(
                check_id="platform.windows",
                status=CheckStatus.PASS,
                message="Running on Windows (win32) — native telemetry APIs supported.",
            )
        ]
    else:
        return [
            PreflightResult(
                check_id="platform.windows",
                status=CheckStatus.WARN,
                message=f"Running on '{sys.platform}'; live Windows collectors are unavailable.",
                remediation="Use LAB/REPLAY mode on non-Windows hosts or deploy Sensor on Windows.",
            )
        ]


def check_configs(config_dir: Path) -> list[PreflightResult]:
    results: list[PreflightResult] = []
    targets: list[tuple[str, type[CoreConfig | SensorConfig | ScoringConfig | PolicyConfig]]] = [
        ("core.yaml", CoreConfig),
        ("sensor.yaml", SensorConfig),
        ("scoring.yaml", ScoringConfig),
        ("policy.yaml", PolicyConfig),
    ]
    for filename, model_cls in targets:
        path = config_dir / filename
        try:
            loaded = load_yaml_config(path, model_cls)
            results.append(
                PreflightResult(
                    check_id=f"config.{filename}",
                    status=CheckStatus.PASS,
                    message=f"Validated {filename} (sha256={loaded.sha256[:12]}...).",
                )
            )
        except ConfigurationError as exc:
            results.append(
                PreflightResult(
                    check_id=f"config.{filename}",
                    status=CheckStatus.FAIL,
                    message=str(exc),
                    remediation=f"Fix schema/policy violations in {path} and re-run preflight.",
                )
            )
    return results


def check_privilege_posture() -> list[PreflightResult]:
    if is_process_elevated():
        return [
            PreflightResult(
                check_id="security.privilege_posture",
                status=CheckStatus.WARN,
                message="Current shell/process is running elevated (Administrator/root).",
                remediation=(
                    "Run BlackSpyre Core, API, and UI under an unprivileged standard user account. "
                    "Never rely on Administrator privileges for convenience."
                ),
            )
        ]
    return [
        PreflightResult(
            check_id="security.privilege_posture",
            status=CheckStatus.PASS,
            message="Current process is unprivileged (matches Core/API least-privilege model).",
        )
    ]


def check_port_available(host: str, port: int, check_id: str) -> PreflightResult:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.2)
        in_use = sock.connect_ex((host, port)) == 0
    if in_use:
        return PreflightResult(
            check_id=check_id,
            status=CheckStatus.WARN,
            message=f"{host}:{port} appears to be in use.",
            remediation="Stop the conflicting listener or change the port in config YAML.",
        )
    return PreflightResult(
        check_id=check_id,
        status=CheckStatus.PASS,
        message=f"Loopback endpoint {host}:{port} is available.",
    )


def check_storage_paths(core_cfg: CoreConfig, sensor_cfg: SensorConfig) -> list[PreflightResult]:
    paths = [
        ("storage.core_data", Path(core_cfg.storage.data_dir)),
        ("storage.evidence_exports", Path(core_cfg.storage.evidence_export_dir)),
        ("storage.sensor_spool", Path(sensor_cfg.spool.spool_dir)),
    ]
    results: list[PreflightResult] = []
    for cid, target in paths:
        ok, msg = check_path_writable_readonly(target)
        results.append(
            PreflightResult(
                check_id=cid,
                status=CheckStatus.PASS if ok else CheckStatus.FAIL,
                message=msg,
                remediation=None if ok else f"Ensure a valid parent directory exists for {target}.",
            )
        )
    return results


def check_secret_store_and_credentials(
    core_cfg: CoreConfig,
    sensor_cfg: SensorConfig,
) -> list[PreflightResult]:
    results: list[PreflightResult] = []
    if core_cfg.secrets.provider == "dpapi":
        try:
            core_store = DpapiSecretStore(Path(core_cfg.secrets.secret_dir))
            results.append(
                PreflightResult(
                    check_id="secrets.dpapi",
                    status=CheckStatus.PASS,
                    message="Windows DPAPI SecretStore adapter is available.",
                )
            )
            token_key = core_cfg.grpc.auth_token_key
            console_key = core_cfg.api.auth_token_key
            if core_store.exists(token_key):
                results.append(
                    PreflightResult(
                        check_id="secrets.grpc_token",
                        status=CheckStatus.PASS,
                        message=f"Local gRPC credential '{token_key}' exists in Core SecretStore.",
                    )
                )
            else:
                results.append(
                    PreflightResult(
                        check_id="secrets.grpc_token",
                        status=CheckStatus.WARN,
                        message=f"Local gRPC credential '{token_key}' not generated yet.",
                        remediation=(
                            "Run `blackspyre start` (auto-provisions local secrets) or "
                            "`blackspyre setup-secrets`."
                        ),
                    )
                )
            if core_store.exists(console_key):
                results.append(
                    PreflightResult(
                        check_id="secrets.console_token",
                        status=CheckStatus.PASS,
                        message=(f"Console credential '{console_key}' exists in Core SecretStore."),
                    )
                )
            else:
                results.append(
                    PreflightResult(
                        check_id="secrets.console_token",
                        status=CheckStatus.WARN,
                        message=f"Console credential '{console_key}' not generated yet.",
                        remediation=(
                            "Run `blackspyre start` (auto-provisions local secrets) or "
                            "`blackspyre setup-secrets`."
                        ),
                    )
                )
        except (SecretStoreUnavailableError, SecretStoreError) as exc:
            results.append(
                PreflightResult(
                    check_id="secrets.dpapi",
                    status=CheckStatus.WARN,
                    message=str(exc),
                    remediation=(
                        "DPAPI is required for Windows production-like runs. "
                        "Use ephemeral_dev only inside dev/test environments."
                    ),
                )
            )
    else:
        results.append(
            PreflightResult(
                check_id="secrets.provider",
                status=CheckStatus.WARN,
                message=f"Secret provider is '{core_cfg.secrets.provider}' (non-production).",
                remediation="Switch secrets.provider to 'dpapi' before production-like runs.",
            )
        )

    if core_cfg.api.auth_token_key == core_cfg.grpc.auth_token_key:
        results.append(
            PreflightResult(
                check_id="config.secret_separation",
                status=CheckStatus.FAIL,
                message="API console auth_token_key must not reuse gRPC auth_token_key.",
                remediation=(
                    "Set api.auth_token_key to 'blackspyre_console_token' and keep "
                    "grpc.auth_token_key distinct."
                ),
            )
        )
    if core_cfg.grpc.auth_token_key != sensor_cfg.transport.auth_token_key:
        results.append(
            PreflightResult(
                check_id="config.auth_token_key_match",
                status=CheckStatus.FAIL,
                message="Core and Sensor auth_token_key values do not match.",
                remediation="Align grpc.auth_token_key and transport.auth_token_key in YAML.",
            )
        )
    return results


def check_config_compatibility(
    core_cfg: CoreConfig,
    sensor_cfg: SensorConfig,
) -> list[PreflightResult]:
    results: list[PreflightResult] = []
    if core_cfg.grpc.bind_port != sensor_cfg.transport.core_port:
        results.append(
            PreflightResult(
                check_id="config.grpc_port_match",
                status=CheckStatus.FAIL,
                message=(
                    f"Core gRPC port ({core_cfg.grpc.bind_port}) differs from "
                    f"Sensor core_port ({sensor_cfg.transport.core_port})."
                ),
                remediation="Align core.yaml grpc.bind_port with sensor.yaml transport.core_port.",
            )
        )
    else:
        results.append(
            PreflightResult(
                check_id="config.grpc_port_match",
                status=CheckStatus.PASS,
                message=f"Core and Sensor gRPC port match ({core_cfg.grpc.bind_port}).",
            )
        )
    if core_cfg.endpoint_id != sensor_cfg.endpoint_id:
        results.append(
            PreflightResult(
                check_id="config.endpoint_id_match",
                status=CheckStatus.WARN,
                message="Core and Sensor endpoint_id differ.",
                remediation=(
                    "Align endpoint_id in core.yaml and sensor.yaml for local single-host MVP."
                ),
            )
        )
    return results


def check_telemetry_channels(sensor_cfg: SensorConfig) -> list[PreflightResult]:
    results: list[PreflightResult] = []
    if sensor_cfg.collectors.enable_winevent:
        for ch in sensor_cfg.collectors.winevent_channels:
            ok, msg = probe_sysmon_channel(ch, label="Event Log")
            results.append(
                PreflightResult(
                    check_id=f"telemetry.winevent.{ch}",
                    status=CheckStatus.PASS if ok else CheckStatus.WARN,
                    message=msg,
                    remediation=(
                        None
                        if ok
                        else "Ensure the sensor account is in 'Event Log Readers' with read ACL."
                    ),
                )
            )
    if sensor_cfg.collectors.enable_sysmon:
        ok, msg = probe_sysmon_channel(sensor_cfg.collectors.sysmon_channel)
        results.append(
            PreflightResult(
                check_id="telemetry.sysmon",
                status=CheckStatus.PASS if ok else CheckStatus.WARN,
                message=msg,
                remediation=(
                    None
                    if ok
                    else (
                        "Optional: manually install Sysmon using "
                        "config/sysmon/blackspyre-sysmon.xml "
                        "and grant read ACL to 'Event Log Readers'. BlackSpyre will never install "
                        "Sysmon or elevate privileges automatically."
                    )
                ),
            )
        )
    if sensor_cfg.collectors.enable_filesystem:
        if not sensor_cfg.collectors.watched_directories:
            results.append(
                PreflightResult(
                    check_id="telemetry.filesystem",
                    status=CheckStatus.PASS,
                    message="No watch directories configured (safe scoped default).",
                )
            )
        else:
            for raw_dir in sensor_cfg.collectors.watched_directories:
                ok, msg = is_safe_watch_directory(raw_dir)
                results.append(
                    PreflightResult(
                        check_id=f"telemetry.filesystem.{Path(raw_dir).name or 'dir'}",
                        status=CheckStatus.PASS if ok else CheckStatus.FAIL,
                        message=msg,
                        remediation=None
                        if ok
                        else "Configure an existing non-root directory path.",
                    )
                )
    return results


def run_preflight(config_dir: Path = Path("config/default")) -> list[PreflightResult]:
    """Execute all read-only M1 preflight checks without modifying the host."""
    results: list[PreflightResult] = []
    results.extend(check_python_runtime())
    results.extend(check_windows_platform())
    results.extend(check_privilege_posture())
    results.extend(check_configs(config_dir))

    try:
        core_cfg = load_yaml_config(config_dir / "core.yaml", CoreConfig).model
        sensor_cfg = load_yaml_config(config_dir / "sensor.yaml", SensorConfig).model
        results.append(
            check_port_available(core_cfg.api.bind_host, core_cfg.api.bind_port, "ports.api")
        )
        results.append(
            check_port_available(core_cfg.grpc.bind_host, core_cfg.grpc.bind_port, "ports.grpc")
        )
        results.extend(check_storage_paths(core_cfg, sensor_cfg))
        results.extend(check_secret_store_and_credentials(core_cfg, sensor_cfg))
        results.extend(check_config_compatibility(core_cfg, sensor_cfg))
        results.extend(check_telemetry_channels(sensor_cfg))
    except ConfigurationError:
        pass

    return results


def format_preflight_report(results: list[PreflightResult], *, as_json: bool = False) -> str:
    if as_json:
        return json.dumps([asdict(r) for r in results], indent=2)
    lines: list[str] = ["BlackSpyre M1 Preflight Report (Read-Only)"]
    lines.append("=" * 46)
    for r in results:
        lines.append(f"[{r.status.value}] {r.check_id}: {r.message}")
        if r.remediation:
            lines.append(f"       Remediation: {r.remediation}")
    has_fail = any(r.status == CheckStatus.FAIL for r in results)
    lines.append("=" * 46)
    lines.append(f"Overall: {'FAIL' if has_fail else 'PASS (with warnings if noted)'}")
    return "\n".join(lines)
