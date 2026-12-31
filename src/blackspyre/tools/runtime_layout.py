"""Packaged Windows runtime layout separating immutable app files from user data.

Never writes mutable state (DB, spool, logs, DPAPI secrets, evidence exports, or
user config) into the installation / Program Files directory.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Any

import yaml

from blackspyre.config.loader import load_yaml_config
from blackspyre.config.models import CoreConfig, SensorConfig

_STATIC_POLICY_FILES: tuple[str, ...] = (
    "scoring.yaml",
    "policy.yaml",
    "incidents.yaml",
    "response.yaml",
)


def default_user_data_dir() -> Path:
    """Return the per-user mutable BlackSpyre data directory (%LOCALAPPDATA%\\BlackSpyre)."""
    if os.name == "nt":
        local_app_data = os.environ.get("LOCALAPPDATA")
        if local_app_data:
            return Path(local_app_data) / "BlackSpyre"
    return Path.home() / ".local" / "share" / "blackspyre"


def _write_yaml_atomic(target: Path, data: dict[str, Any]) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(".yaml.tmp")
    tmp.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    tmp.replace(target)


def materialize_packaged_config(default_config_dir: Path, data_dir: Path) -> Path:
    """Materialize writable user configs pointing mutable paths strictly into ``data_dir``.

    Existing files inside ``data_dir/config`` are preserved so upgrades and restarts
    never overwrite user customizations or existing runtime paths.
    """
    resolved_defaults = default_config_dir.resolve()
    resolved_data = data_dir.resolve()
    user_cfg_dir = resolved_data / "config"
    user_cfg_dir.mkdir(parents=True, exist_ok=True)

    # Ensure core/sensor mutable directory layout exists without touching any existing files.
    for rel in (
        "core/data",
        "core/evidence_exports",
        "core/deception",
        "core/logs",
        "core/secrets",
        "sensor/spool",
        "sensor/logs",
        "sensor/secrets",
        "runtime/supervisor/logs",
    ):
        (resolved_data / rel).mkdir(parents=True, exist_ok=True)

    for filename in _STATIC_POLICY_FILES:
        src = resolved_defaults / filename
        dst = user_cfg_dir / filename
        if src.is_file() and not dst.exists():
            shutil.copy2(src, dst)

    core_dst = user_cfg_dir / "core.yaml"
    if not core_dst.exists():
        raw_core = yaml.safe_load((resolved_defaults / "core.yaml").read_text(encoding="utf-8"))
        if not isinstance(raw_core, dict):
            raise ValueError("Invalid default core.yaml structure.")
        storage = raw_core.setdefault("storage", {})
        storage["data_dir"] = str(resolved_data / "core" / "data")
        storage["evidence_export_dir"] = str(resolved_data / "core" / "evidence_exports")
        logging_cfg = raw_core.setdefault("logging", {})
        logging_cfg["log_dir"] = str(resolved_data / "core" / "logs")
        secrets_cfg = raw_core.setdefault("secrets", {})
        secrets_cfg["secret_dir"] = str(resolved_data / "core" / "secrets")
        deception_cfg = raw_core.setdefault("deception", {})
        deception_cfg["managed_root"] = str(resolved_data / "core" / "deception")
        _write_yaml_atomic(core_dst, raw_core)
        load_yaml_config(core_dst, CoreConfig)

    sensor_dst = user_cfg_dir / "sensor.yaml"
    if not sensor_dst.exists():
        raw_sensor = yaml.safe_load((resolved_defaults / "sensor.yaml").read_text(encoding="utf-8"))
        if not isinstance(raw_sensor, dict):
            raise ValueError("Invalid default sensor.yaml structure.")
        spool_cfg = raw_sensor.setdefault("spool", {})
        spool_cfg["spool_dir"] = str(resolved_data / "sensor" / "spool")
        logging_s = raw_sensor.setdefault("logging", {})
        logging_s["log_dir"] = str(resolved_data / "sensor" / "logs")
        secrets_s = raw_sensor.setdefault("secrets", {})
        secrets_s["secret_dir"] = str(resolved_data / "sensor" / "secrets")
        _write_yaml_atomic(sensor_dst, raw_sensor)
        load_yaml_config(sensor_dst, SensorConfig)

    return user_cfg_dir
