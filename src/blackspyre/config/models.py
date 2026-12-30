"""Strict Pydantic configuration schemas enforcing safe MVP defaults."""

import ipaddress
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from blackspyre.domain.versions import CONFIG_SCHEMA_VERSION

EnvironmentName = Literal["dev", "test", "staging", "prod"]
OverflowPolicyName = Literal["drop_oldest_low_priority", "drop_newest_low_priority"]
SecretProviderName = Literal["dpapi", "ephemeral_dev"]


class LoggingConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    log_dir: str = Field(min_length=1)
    json_format: bool = True
    redact_secrets: bool = True

    @field_validator("redact_secrets")
    @classmethod
    def require_secret_redaction(cls, value: bool) -> bool:
        if not value:
            raise ValueError("redact_secrets cannot be disabled.")
        return value


class SecretsConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    provider: SecretProviderName = "dpapi"
    allow_ephemeral_dev_fallback: bool = False
    secret_dir: str = Field(min_length=1)


class ApiConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    bind_host: str = "127.0.0.1"
    bind_port: int = Field(default=8443, ge=1, le=65535)
    allow_non_loopback_bind: bool = False
    allowed_origins: list[str] = Field(default_factory=list)
    auth_token_key: str = Field(default="blackspyre_console_token", min_length=1, max_length=128)

    @field_validator("allowed_origins")
    @classmethod
    def forbid_wildcard_origins(cls, origins: list[str]) -> list[str]:
        for origin in origins:
            if "*" in origin:
                raise ValueError("Wildcard CORS origins are strictly forbidden.")
        return origins

    @model_validator(mode="after")
    def enforce_loopback_default(self) -> "ApiConfig":
        if not self.allow_non_loopback_bind:
            try:
                addr = ipaddress.ip_address(self.bind_host)
            except ValueError as exc:
                raise ValueError(
                    f"bind_host '{self.bind_host}' must be a loopback IP when "
                    "allow_non_loopback_bind is false."
                ) from exc
            if not addr.is_loopback:
                raise ValueError(
                    f"Non-loopback API bind '{self.bind_host}' is disallowed in local MVP."
                )
        return self


class GrpcConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    bind_host: str = "127.0.0.1"
    bind_port: int = Field(default=50051, ge=1, le=65535)
    require_auth: bool = True
    require_mtls: bool = False
    max_message_bytes: int = Field(default=4194304, ge=65536, le=67108864)
    auth_token_key: str = Field(default="blackspyre_local_grpc_token", min_length=1, max_length=128)

    @field_validator("require_auth")
    @classmethod
    def require_grpc_auth(cls, value: bool) -> bool:
        if not value:
            raise ValueError("gRPC authentication cannot be disabled.")
        return value


class StorageConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    data_dir: str = Field(min_length=1)
    sqlite_filename: str = Field(min_length=1)
    wal_mode: bool = True
    writer_batch_size: int = Field(default=256, ge=1, le=10000)
    writer_queue_capacity: int = Field(default=10000, ge=100, le=1000000)
    evidence_export_dir: str = Field(min_length=1)


class RuntimeConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    require_unprivileged: bool = True


class DeceptionConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: bool = True
    config_version: str = Field(default="deception-v1.0.0", min_length=1, max_length=64)
    managed_root: str = Field(default="runtime/core/deception", min_length=1, max_length=512)
    self_suppression_window_seconds: int = Field(default=15, ge=1, le=120)
    max_assets: int = Field(default=128, ge=1, le=1000)


class CoreConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: str = CONFIG_SCHEMA_VERSION
    environment: EnvironmentName = "dev"
    endpoint_id: str = Field(min_length=1, max_length=128)
    api: ApiConfig
    grpc: GrpcConfig
    storage: StorageConfig
    logging: LoggingConfig
    secrets: SecretsConfig
    runtime: RuntimeConfig
    deception: DeceptionConfig = Field(default_factory=DeceptionConfig)

    @model_validator(mode="after")
    def enforce_prod_secret_safety(self) -> "CoreConfig":
        if self.environment in {"staging", "prod"} and (
            self.secrets.provider == "ephemeral_dev" or self.secrets.allow_ephemeral_dev_fallback
        ):
            raise ValueError(
                "ephemeral_dev secret provider is forbidden in staging/prod environments."
            )
        if self.api.auth_token_key == self.grpc.auth_token_key:
            raise ValueError(
                "api.auth_token_key and grpc.auth_token_key must be distinct logical secrets."
            )
        return self


class TransportClientConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    core_host: str = "127.0.0.1"
    core_port: int = Field(default=50051, ge=1, le=65535)
    require_auth: bool = True
    require_mtls: bool = False
    reconnect_initial_backoff_ms: int = Field(default=500, ge=50, le=60000)
    reconnect_max_backoff_ms: int = Field(default=30000, ge=500, le=300000)
    reconnect_jitter_ratio: float = Field(default=0.2, ge=0.0, le=0.5)
    auth_token_key: str = Field(default="blackspyre_local_grpc_token", min_length=1, max_length=128)

    @field_validator("require_auth")
    @classmethod
    def require_client_auth(cls, value: bool) -> bool:
        if not value:
            raise ValueError("Sensor gRPC authentication cannot be disabled.")
        return value


class SpoolConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    spool_dir: str = Field(min_length=1)
    max_bytes: int = Field(default=134217728, ge=1048576)
    max_events: int = Field(default=250000, ge=100)
    overflow_policy: OverflowPolicyName = "drop_oldest_low_priority"


class HeartbeatConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    interval_seconds: int = Field(default=15, ge=1, le=300)


class CollectorsConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    sysmon_channel: str = "Microsoft-Windows-Sysmon/Operational"
    enable_sysmon: bool = True
    enable_winevent: bool = True
    winevent_channels: list[str] = Field(default_factory=lambda: ["Application", "System"])
    winevent_poll_interval_seconds: float = Field(default=1.0, ge=0.1, le=60.0)
    winevent_initial_lookback_records: int = Field(default=5, ge=0, le=100)
    enable_filesystem: bool = True
    watched_directories: list[str] = Field(default_factory=list)


class SensorConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: str = CONFIG_SCHEMA_VERSION
    environment: EnvironmentName = "dev"
    endpoint_id: str = Field(min_length=1, max_length=128)
    sensor_id: str = Field(min_length=1, max_length=128)
    transport: TransportClientConfig
    spool: SpoolConfig
    heartbeat: HeartbeatConfig
    collectors: CollectorsConfig
    logging: LoggingConfig
    secrets: SecretsConfig

    @model_validator(mode="after")
    def enforce_prod_secret_safety(self) -> "SensorConfig":
        if self.environment in {"staging", "prod"} and (
            self.secrets.provider == "ephemeral_dev" or self.secrets.allow_ephemeral_dev_fallback
        ):
            raise ValueError(
                "ephemeral_dev secret provider is forbidden in staging/prod environments."
            )
        return self


class RiskBandBounds(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    min_score: float = Field(ge=0.0, le=100.0)
    max_score: float = Field(ge=0.0, le=100.0)

    @model_validator(mode="after")
    def check_order(self) -> "RiskBandBounds":
        if self.min_score > self.max_score:
            raise ValueError("min_score must be <= max_score.")
        return self


class RiskBandsConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    informational: RiskBandBounds
    elevated: RiskBandBounds
    suspicious: RiskBandBounds
    high: RiskBandBounds
    critical: RiskBandBounds


class DecayConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    default_half_life_minutes: float = Field(gt=0.0)
    min_half_life_minutes: float = Field(gt=0.0)
    class_half_lives_minutes: dict[str, float] = Field(
        default_factory=lambda: {
            "process": 60.0,
            "network": 45.0,
            "file": 30.0,
            "registry": 180.0,
            "dns": 30.0,
            "winevent": 20.0,
            "deception": 90.0,
            "correlation": 120.0,
        }
    )


class EvidenceWeightsConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    severity_base_weights: dict[str, float] = Field(
        default_factory=lambda: {
            "informational": 5.0,
            "low": 12.0,
            "medium": 24.0,
            "high": 40.0,
            "critical": 60.0,
        }
    )
    confidence_multipliers: dict[str, float] = Field(
        default_factory=lambda: {
            "low": 0.6,
            "medium": 1.0,
            "high": 1.25,
        }
    )
    correlation_uplift: float = Field(default=15.0, ge=0.0, le=50.0)
    diminishing_returns_factor: float = Field(default=0.5, gt=0.0, le=1.0)
    diversity_bonus_per_class: float = Field(default=8.0, ge=0.0, le=25.0)
    diversity_bonus_cap: float = Field(default=24.0, ge=0.0, le=50.0)


class PropagationConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    max_hop_depth: int = Field(ge=1, le=8)
    per_hop_attenuation: float = Field(gt=0.0, le=1.0)
    cycle_protection: bool = True
    max_propagated_per_target: float = Field(default=35.0, ge=0.0, le=100.0)
    edge_weights: dict[str, float] = Field(
        default_factory=lambda: {
            "SPAWNED": 0.6,
            "CREATED": 0.4,
            "MODIFIED": 0.5,
            "OBSERVED_ON": 0.25,
        }
    )
    # Explicit policy: Host risk is bounded weighted aggregation, never raw max child risk.
    host_aggregation_weight: float = Field(default=0.35, ge=0.0, le=1.0)

    @field_validator("cycle_protection")
    @classmethod
    def require_cycle_protection(cls, value: bool) -> bool:
        if not value:
            raise ValueError("cycle_protection cannot be disabled.")
        return value


class ScoringConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: str = CONFIG_SCHEMA_VERSION
    config_version: str = Field(min_length=1)
    risk_bands: RiskBandsConfig
    decay: DecayConfig
    weights: EvidenceWeightsConfig = Field(default_factory=EvidenceWeightsConfig)
    propagation: PropagationConfig


class RateLimitsConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    max_actions_per_minute: int = Field(ge=1, le=60)
    per_target_cooldown_seconds: int = Field(ge=0)
    circuit_breaker_failure_threshold: int = Field(ge=1, le=20)


class PolicyConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: str = CONFIG_SCHEMA_VERSION
    policy_version: str = Field(min_length=1)
    default_mode: Literal["SIMULATE", "APPROVAL_REQUIRED", "CONTROLLED_AUTO"] = "SIMULATE"
    allow_controlled_auto: bool = False
    enable_destructive_actions: bool = False
    response_executor_enabled: bool = False
    allow_arbitrary_shell: bool = False
    protected_processes: list[str] = Field(min_length=1)
    rate_limits: RateLimitsConfig

    @field_validator("allow_arbitrary_shell")
    @classmethod
    def forbid_arbitrary_shell(cls, value: bool) -> bool:
        if value:
            raise ValueError("allow_arbitrary_shell is permanently prohibited in BlackSpyre.")
        return value

    @model_validator(mode="after")
    def enforce_safe_defaults(self) -> "PolicyConfig":
        if self.default_mode == "CONTROLLED_AUTO" and not self.allow_controlled_auto:
            raise ValueError(
                "default_mode cannot be CONTROLLED_AUTO when allow_controlled_auto is false."
            )
        if self.default_mode != "SIMULATE" and not self.response_executor_enabled:
            raise ValueError("Non-SIMULATE default_mode requires response_executor_enabled=true.")
        return self
