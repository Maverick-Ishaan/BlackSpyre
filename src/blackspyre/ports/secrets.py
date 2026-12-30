"""Abstract SecretStore port isolating domain code from OS secret mechanisms."""

from typing import Protocol


class SecretStore(Protocol):
    """Interface for storing, retrieving, rotating, and deleting secrets.

    Implementations must never log secret values or commit them to disk unencrypted
    outside explicitly marked ephemeral development/test providers.
    """

    @property
    def provider_name(self) -> str:
        """Identifier of the active secret backend."""
        ...

    @property
    def is_ephemeral_dev_provider(self) -> bool:
        """True only for non-production development/test providers."""
        ...

    def get_secret(self, key: str) -> str:
        """Retrieve a secret value by logical key."""
        ...

    def set_secret(self, key: str, value: str) -> None:
        """Store or overwrite a secret value by logical key."""
        ...

    def delete_secret(self, key: str) -> None:
        """Remove a stored secret value if present."""
        ...

    def rotate_secret(self, key: str, new_value: str) -> None:
        """Atomically replace an existing secret value."""
        ...

    def exists(self, key: str) -> bool:
        """Return True if a secret exists for the given logical key."""
        ...
