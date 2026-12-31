"""Tests for packaged Windows runtime data layout and CLI/portable path safety."""

from __future__ import annotations

from pathlib import Path

import pytest

from blackspyre.config.loader import load_yaml_config
from blackspyre.config.models import CoreConfig, SensorConfig
from blackspyre.tools.runtime_layout import (
    default_user_data_dir,
    materialize_packaged_config,
)


@pytest.mark.unit
def test_materialize_packaged_config_isolates_mutable_paths(tmp_path: Path) -> None:
    data_dir = tmp_path / "user_data"
    user_cfg_dir = materialize_packaged_config(Path("config/default"), data_dir)

    assert user_cfg_dir == data_dir.resolve() / "config"
    assert (user_cfg_dir / "core.yaml").is_file()
    assert (user_cfg_dir / "sensor.yaml").is_file()
    assert (user_cfg_dir / "scoring.yaml").is_file()
    assert (user_cfg_dir / "policy.yaml").is_file()

    core = load_yaml_config(user_cfg_dir / "core.yaml", CoreConfig).model
    sensor = load_yaml_config(user_cfg_dir / "sensor.yaml", SensorConfig).model

    # Every mutable path must live inside data_dir (never inside repo/install dir).
    resolved_data = str(data_dir.resolve())
    assert core.storage.data_dir.startswith(resolved_data)
    assert core.storage.evidence_export_dir.startswith(resolved_data)
    assert core.logging.log_dir.startswith(resolved_data)
    assert core.secrets.secret_dir.startswith(resolved_data)
    assert core.deception.managed_root.startswith(resolved_data)
    assert sensor.spool.spool_dir.startswith(resolved_data)
    assert sensor.logging.log_dir.startswith(resolved_data)
    assert sensor.secrets.secret_dir.startswith(resolved_data)

    # Second call preserves customized existing user config files.
    marker = "\n# user-custom-marker\n"
    core_path = user_cfg_dir / "core.yaml"
    core_path.write_text(core_path.read_text(encoding="utf-8") + marker, encoding="utf-8")
    materialize_packaged_config(Path("config/default"), data_dir)
    assert marker in core_path.read_text(encoding="utf-8")


@pytest.mark.unit
def test_default_user_data_dir_names_blackspyre() -> None:
    d = default_user_data_dir()
    assert d.name.lower() == "blackspyre"
