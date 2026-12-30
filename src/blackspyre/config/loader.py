"""Fail-closed YAML configuration loader with canonical SHA-256 hashing."""

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ValidationError

from blackspyre.domain.errors import ConfigurationError
from blackspyre.domain.events import canonical_json_dumps


@dataclass(frozen=True)
class LoadedConfig[TModel: BaseModel]:
    """Validated configuration object paired with its source path and SHA-256 hash."""

    model: TModel
    source_path: Path
    sha256: str


def compute_config_hash(model: BaseModel) -> str:
    """Compute a deterministic SHA-256 hash of a validated configuration model."""
    canonical = canonical_json_dumps(model.model_dump(mode="json"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load_yaml_config[TModel: BaseModel](
    path: Path,
    model_cls: type[TModel],
    *,
    env_overrides: dict[str, Any] | None = None,
) -> LoadedConfig[TModel]:
    """Load, validate, and hash a YAML configuration file (fail closed)."""
    if not path.is_file():
        raise ConfigurationError(f"Configuration file not found: {path}")

    try:
        raw_text = path.read_text(encoding="utf-8")
        data = yaml.safe_load(raw_text)
    except OSError as exc:
        raise ConfigurationError(f"Failed reading configuration file {path}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise ConfigurationError(f"Malformed YAML in configuration file {path}: {exc}") from exc

    if not isinstance(data, dict):
        raise ConfigurationError(f"Configuration root must be a YAML mapping in {path}.")

    merged: dict[str, Any] = dict(data)
    if env_overrides:
        merged.update(env_overrides)

    try:
        model = model_cls.model_validate(merged)
    except ValidationError as exc:
        raise ConfigurationError(f"Configuration validation failed for {path}:\n{exc}") from exc

    return LoadedConfig(
        model=model,
        source_path=path.resolve(),
        sha256=compute_config_hash(model),
    )


def load_safe_env_overrides() -> dict[str, str]:
    """Read only explicitly allowlisted non-secret BLACKSPYRE_* overrides."""
    allowed = {"BLACKSPYRE_ENVIRONMENT": "environment", "BLACKSPYRE_ENDPOINT_ID": "endpoint_id"}
    overrides: dict[str, str] = {}
    for env_key, target_key in allowed.items():
        val = os.environ.get(env_key)
        if val is not None and val.strip():
            overrides[target_key] = val.strip()
    return overrides
