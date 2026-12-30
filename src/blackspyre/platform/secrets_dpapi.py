"""Windows DPAPI-backed SecretStore adapter (fails closed when unavailable)."""

import hashlib
import sys
from pathlib import Path

from blackspyre.domain.errors import SecretStoreError, SecretStoreUnavailableError

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    class _DataBlob(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    _CRYPTPROTECT_UI_FORBIDDEN = 0x01


class DpapiSecretStore:
    """Stores secrets encrypted per-Windows-user via DPAPI inside a scoped directory.

    Production-like environments fail closed if Windows DPAPI is unavailable.
    """

    def __init__(self, secret_dir: Path) -> None:
        if sys.platform != "win32":
            raise SecretStoreUnavailableError(
                "Windows DPAPI SecretStore is unavailable on non-Windows platforms."
            )
        self._secret_dir = secret_dir.resolve()

    @property
    def provider_name(self) -> str:
        return "dpapi"

    @property
    def is_ephemeral_dev_provider(self) -> bool:
        return False

    def _secret_path(self, key: str) -> Path:
        normalized = key.strip()
        if not normalized or "/" in normalized or "\\" in normalized or ".." in normalized:
            raise SecretStoreError("Invalid secret key identifier.")
        digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
        return self._secret_dir / f"{digest}.dpapi"

    def _protect(self, plaintext: bytes) -> bytes:
        if sys.platform != "win32":
            raise SecretStoreUnavailableError("DPAPI unavailable.")
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        buf = ctypes.create_string_buffer(plaintext, len(plaintext))
        blob_in = _DataBlob(len(plaintext), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
        blob_out = _DataBlob()
        ok = crypt32.CryptProtectData(
            ctypes.byref(blob_in),
            None,
            None,
            None,
            None,
            _CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(blob_out),
        )
        if not ok:
            raise SecretStoreUnavailableError("DPAPI CryptProtectData failed.")
        try:
            return ctypes.string_at(blob_out.pbData, blob_out.cbData)
        finally:
            kernel32.LocalFree(blob_out.pbData)

    def _unprotect(self, ciphertext: bytes) -> bytes:
        if sys.platform != "win32":
            raise SecretStoreUnavailableError("DPAPI unavailable.")
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        buf = ctypes.create_string_buffer(ciphertext, len(ciphertext))
        blob_in = _DataBlob(len(ciphertext), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
        blob_out = _DataBlob()
        ok = crypt32.CryptUnprotectData(
            ctypes.byref(blob_in),
            None,
            None,
            None,
            None,
            _CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(blob_out),
        )
        if not ok:
            raise SecretStoreError("DPAPI CryptUnprotectData failed for stored secret.")
        try:
            return ctypes.string_at(blob_out.pbData, blob_out.cbData)
        finally:
            kernel32.LocalFree(blob_out.pbData)

    def get_secret(self, key: str) -> str:
        path = self._secret_path(key)
        if not path.is_file():
            raise SecretStoreError(f"Secret not found for key '{key}'.")
        raw = self._unprotect(path.read_bytes())
        return raw.decode("utf-8")

    def set_secret(self, key: str, value: str) -> None:
        if not value:
            raise SecretStoreError("Secret value must not be empty.")
        self._secret_dir.mkdir(parents=True, exist_ok=True)
        path = self._secret_path(key)
        tmp = path.with_suffix(".dpapi.tmp")
        tmp.write_bytes(self._protect(value.encode("utf-8")))
        tmp.replace(path)

    def delete_secret(self, key: str) -> None:
        path = self._secret_path(key)
        if path.exists():
            path.unlink()

    def rotate_secret(self, key: str, new_value: str) -> None:
        if not self.exists(key):
            raise SecretStoreError(f"Cannot rotate missing secret key '{key}'.")
        self.set_secret(key, new_value)

    def exists(self, key: str) -> bool:
        return self._secret_path(key).is_file()
