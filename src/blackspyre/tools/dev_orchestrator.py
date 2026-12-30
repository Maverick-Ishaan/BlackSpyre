"""Local multi-process development orchestrator preserving privilege boundaries.

M0 NOTE: Launches only contract-verified role dry-runs / readiness checks.
Live Sensor, Core gRPC streaming, and SOC dashboard daemons are introduced in M1+.
"""

import json
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

from blackspyre.config.loader import load_yaml_config
from blackspyre.config.models import CoreConfig, SensorConfig
from blackspyre.domain.errors import PrivilegeBoundaryError
from blackspyre.platform.paths import is_process_elevated


@dataclass(frozen=True)
class RoleProcessSpec:
    role: str
    description: str
    working_dir: str
    config_path: str
    log_dir: str
    command: list[str]
    requires_unprivileged: bool


def build_m0_role_specs(repo_root: Path = Path(".")) -> list[RoleProcessSpec]:
    """Define isolated subprocess boundaries for Sensor, Core, and UI roles."""
    root = repo_root.resolve()
    core_cfg_path = root / "config/default/core.yaml"
    sensor_cfg_path = root / "config/default/sensor.yaml"

    core_cfg = load_yaml_config(core_cfg_path, CoreConfig).model
    sensor_cfg = load_yaml_config(sensor_cfg_path, SensorConfig).model

    return [
        RoleProcessSpec(
            role="core",
            description=(
                "Unprivileged Core role boundary (M0 readiness check only; no M1+ ingestion)"
            ),
            working_dir=str(root),
            config_path=str(core_cfg_path),
            log_dir=str(root / core_cfg.logging.log_dir),
            command=[
                sys.executable,
                "-m",
                "blackspyre.tools.cli",
                "role-status",
                "--role",
                "core",
                "--config",
                str(core_cfg_path),
            ],
            requires_unprivileged=core_cfg.runtime.require_unprivileged,
        ),
        RoleProcessSpec(
            role="sensor",
            description=(
                "Minimal-ACL Sensor role boundary (M0 readiness check only; no M1+ collection)"
            ),
            working_dir=str(root),
            config_path=str(sensor_cfg_path),
            log_dir=str(root / sensor_cfg.logging.log_dir),
            command=[
                sys.executable,
                "-m",
                "blackspyre.tools.cli",
                "role-status",
                "--role",
                "sensor",
                "--config",
                str(sensor_cfg_path),
            ],
            requires_unprivileged=False,
        ),
        RoleProcessSpec(
            role="ui",
            description="Untrusted frontend M0 build/shell boundary (no SOC dashboard in M0)",
            working_dir=str(root / "ui"),
            config_path=str(root / "ui/vite.config.ts"),
            log_dir=str(root / "runtime/ui/logs"),
            command=[
                sys.executable,
                "-m",
                "blackspyre.tools.cli",
                "role-status",
                "--role",
                "ui",
            ],
            requires_unprivileged=True,
        ),
    ]


def run_dev_orchestration(
    *,
    repo_root: Path = Path("."),
    dry_run: bool = False,
    allow_elevated_dev: bool = False,
) -> int:
    """Validate and invoke each isolated role check as a separate subprocess (no shell=True)."""
    specs = build_m0_role_specs(repo_root)

    if is_process_elevated() and not allow_elevated_dev:
        raise PrivilegeBoundaryError(
            "Refusing to launch dev roles elevated. Run as a standard unprivileged user "
            "(never rely on silent elevation)."
        )

    if dry_run:
        print(json.dumps([asdict(s) for s in specs], indent=2))
        return 0

    exit_code = 0
    for spec in specs:
        # Strict subprocess execution: explicit argv list, shell=False, never arbitrary shell text.
        completed = subprocess.run(  # noqa: S603
            spec.command,
            cwd=spec.working_dir,
            check=False,
            capture_output=True,
            text=True,
        )
        sys.stdout.write(f"--- [{spec.role}] exit={completed.returncode} ---\n")
        if completed.stdout:
            sys.stdout.write(completed.stdout)
        if completed.stderr:
            sys.stderr.write(completed.stderr)
        if completed.returncode != 0:
            exit_code = completed.returncode
    return exit_code
