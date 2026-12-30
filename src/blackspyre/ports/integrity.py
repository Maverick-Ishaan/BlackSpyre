"""Integrity hashing and future asymmetric manifest-signer interfaces."""

from typing import Protocol


class Hasher(Protocol):
    """Content hashing abstraction (SHA-256 in MVP)."""

    @property
    def algorithm(self) -> str:
        """Name of the hash algorithm."""
        ...

    def hash_bytes(self, data: bytes) -> str:
        """Return lowercase hex digest for raw bytes."""
        ...


class ManifestSigner(Protocol):
    """Reserved future seam for asymmetric digital signing (not implemented in MVP)."""

    @property
    def key_id(self) -> str:
        """Logical identifier of the signing key."""
        ...

    def sign(self, manifest_bytes: bytes) -> bytes:
        """Produce a detached digital signature."""
        ...

    def verify(self, manifest_bytes: bytes, signature: bytes) -> bool:
        """Verify a detached digital signature."""
        ...
