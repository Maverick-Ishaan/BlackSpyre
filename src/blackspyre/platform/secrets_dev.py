"""Explicitly marked ephemeral SecretStore strictly for dev/test environments."""

import logging

from blackspyre.domain.errors import PrivilegeBoundaryError, SecretStoreError

_logger = logging.getLogger("blackspyre.platform.secrets_dev")


class EphemeralDevSecretStore:
    """In-memory non-persistent secret provider for development and automated tests.

    Never allowed in staging/prod environments. Secrets disappear on process exit.
    """

    def __init__(self, *, environment: str) -> None:
        if environment not in {"dev", "test"}:
            raise PrivilegeBoundaryError(
                f"EphemeralDevSecretStore is forbidden in environment '{environment}'."
            )
        self._environment = environment
        self._store: dict[str, str] = {}
        _logger.warning(
            "Using EPHEMERAL DEV SecretStore (not suitable for production).",
            extra={"environment": environment, "provider": self.provider_name},
        )

    @property
    def provider_name(self) -> str:
        return "ephemeral_dev"

    @property
    def is_ephemeral_dev_provider(self) -> bool:
        return True

    def _validate_key(self, key: str) -> str:
        normalized = key.strip()
        if not normalized or "/" in normalized or "\\" in normalized or ".." in normalized:
            raise SecretStoreError("Invalid secret key identifier.")
        return normalized

    def get_secret(self, key: str) -> str:
        k = self._validate_key(key)
        if k not in self._store:
            raise SecretStoreError(f"Secret not found for key '{k}'.")
        return self._store[k]

    def set_secret(self, key: str, value: str) -> None:
        k = self._validate_key(key)
        if not value:
            raise SecretStoreError("Secret value must not be empty.")
        self._store[k] = value

    def delete_secret(self, key: str) -> None:
        k = self._validate_key(key)
        self._store.pop(k, None)

    def rotate_secret(self, key: str, new_value: str) -> None:
        k = self._validate_key(key)
        if k not in self._store:
            raise SecretStoreError(f"Cannot rotate missing secret key '{k}'.")
        if not new_value:
            raise SecretStoreError("Replacement secret value must not be empty.")
        self._store[k] = new_value

    def exists(self, key: str) -> bool:
        return self._validate_key(key) in self._store
