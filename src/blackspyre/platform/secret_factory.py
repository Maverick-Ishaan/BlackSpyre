"""SecretStore provider factory enforcing fail-closed production semantics."""

from pathlib import Path

from blackspyre.config.models import EnvironmentName, SecretsConfig
from blackspyre.domain.errors import PrivilegeBoundaryError, SecretStoreUnavailableError
from blackspyre.platform.secrets_dev import EphemeralDevSecretStore
from blackspyre.platform.secrets_dpapi import DpapiSecretStore
from blackspyre.ports.secrets import SecretStore


def build_secret_store(
    config: SecretsConfig,
    *,
    environment: EnvironmentName,
    base_dir: Path | None = None,
) -> SecretStore:
    """Instantiate configured SecretStore; never silently downgrade in staging/prod."""
    secret_dir = (base_dir / config.secret_dir) if base_dir else Path(config.secret_dir)
    if config.provider == "dpapi":
        try:
            return DpapiSecretStore(secret_dir)
        except SecretStoreUnavailableError:
            if config.allow_ephemeral_dev_fallback and environment in {"dev", "test"}:
                return EphemeralDevSecretStore(environment=environment)
            raise

    if environment not in {"dev", "test"}:
        raise PrivilegeBoundaryError(
            f"Secret provider '{config.provider}' is forbidden in environment '{environment}'."
        )
    return EphemeralDevSecretStore(environment=environment)
