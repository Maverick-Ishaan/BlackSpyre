from pathlib import Path

import pytest

from blackspyre.config import (
    CoreConfig,
    PolicyConfig,
    ScoringConfig,
    SensorConfig,
    load_yaml_config,
)
from blackspyre.domain.errors import ConfigurationError


@pytest.mark.unit
def test_default_configs_validate_and_hash_deterministically() -> None:
    root = Path("config/default")
    targets: list[tuple[str, type[CoreConfig | SensorConfig | ScoringConfig | PolicyConfig]]] = [
        ("core.yaml", CoreConfig),
        ("sensor.yaml", SensorConfig),
        ("scoring.yaml", ScoringConfig),
        ("policy.yaml", PolicyConfig),
    ]
    for name, cls in targets:
        first = load_yaml_config(root / name, cls)
        second = load_yaml_config(root / name, cls)
        assert len(first.sha256) == 64
        assert first.sha256 == second.sha256


@pytest.mark.unit
def test_core_config_rejects_non_loopback_bind(tmp_path: Path) -> None:
    bad = tmp_path / "core.yaml"
    bad.write_text(
        Path("config/default/core.yaml")
        .read_text(encoding="utf-8")
        .replace(
            'bind_host: "127.0.0.1"\n  bind_port: 8443', 'bind_host: "0.0.0.0"\n  bind_port: 8443'
        ),
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError):
        load_yaml_config(bad, CoreConfig)


@pytest.mark.unit
def test_core_config_rejects_wildcard_cors_and_disabled_auth(tmp_path: Path) -> None:
    base = Path("config/default/core.yaml").read_text(encoding="utf-8")
    bad_cors = tmp_path / "cors.yaml"
    bad_cors.write_text(base.replace("http://localhost:5173", "*"), encoding="utf-8")
    with pytest.raises(ConfigurationError):
        load_yaml_config(bad_cors, CoreConfig)

    bad_auth = tmp_path / "auth.yaml"
    bad_auth.write_text(base.replace("require_auth: true", "require_auth: false"), encoding="utf-8")
    with pytest.raises(ConfigurationError):
        load_yaml_config(bad_auth, CoreConfig)


@pytest.mark.unit
def test_core_config_forbids_ephemeral_secrets_in_prod(tmp_path: Path) -> None:
    base = Path("config/default/core.yaml").read_text(encoding="utf-8")
    bad = tmp_path / "prod.yaml"
    bad.write_text(
        base.replace('environment: "dev"', 'environment: "prod"').replace(
            'provider: "dpapi"', 'provider: "ephemeral_dev"'
        ),
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError):
        load_yaml_config(bad, CoreConfig)


@pytest.mark.unit
def test_policy_config_forbids_arbitrary_shell(tmp_path: Path) -> None:
    base = Path("config/default/policy.yaml").read_text(encoding="utf-8")
    bad = tmp_path / "policy.yaml"
    bad.write_text(
        base.replace("allow_arbitrary_shell: false", "allow_arbitrary_shell: true"),
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError):
        load_yaml_config(bad, PolicyConfig)


@pytest.mark.unit
def test_scoring_config_forbids_disabling_cycle_protection(tmp_path: Path) -> None:
    base = Path("config/default/scoring.yaml").read_text(encoding="utf-8")
    bad = tmp_path / "scoring.yaml"
    bad.write_text(
        base.replace("cycle_protection: true", "cycle_protection: false"),
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError):
        load_yaml_config(bad, ScoringConfig)
