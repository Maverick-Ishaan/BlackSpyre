import sys
from pathlib import Path

import pytest

from blackspyre.domain.errors import PrivilegeBoundaryError, SecretStoreError
from blackspyre.platform.secrets_dev import EphemeralDevSecretStore
from blackspyre.platform.secrets_dpapi import DpapiSecretStore


@pytest.mark.unit
def test_ephemeral_dev_secret_store_lifecycle() -> None:
    store = EphemeralDevSecretStore(environment="test")
    assert store.is_ephemeral_dev_provider is True
    assert not store.exists("grpc_token")

    store.set_secret("grpc_token", "synthetic-test-value-1")
    assert store.exists("grpc_token")
    assert store.get_secret("grpc_token") == "synthetic-test-value-1"

    store.rotate_secret("grpc_token", "synthetic-test-value-2")
    assert store.get_secret("grpc_token") == "synthetic-test-value-2"

    store.delete_secret("grpc_token")
    assert not store.exists("grpc_token")


@pytest.mark.unit
def test_ephemeral_dev_secret_store_forbidden_in_prod() -> None:
    with pytest.raises(PrivilegeBoundaryError):
        EphemeralDevSecretStore(environment="prod")
    with pytest.raises(PrivilegeBoundaryError):
        EphemeralDevSecretStore(environment="staging")


@pytest.mark.unit
def test_ephemeral_dev_secret_store_rejects_path_traversal_keys() -> None:
    store = EphemeralDevSecretStore(environment="dev")
    for bad_key in ["", "../escape", "a/b", "a\\b"]:
        with pytest.raises(SecretStoreError):
            store.set_secret(bad_key, "val")


@pytest.mark.windows_only
@pytest.mark.unit
def test_dpapi_secret_store_round_trip(tmp_path: Path) -> None:
    if sys.platform != "win32":
        pytest.skip("Windows-only DPAPI test")
    store = DpapiSecretStore(tmp_path / "secrets")
    assert store.is_ephemeral_dev_provider is False
    store.set_secret("local_grpc_token", "dpapi-test-token-value")
    assert store.exists("local_grpc_token")
    assert store.get_secret("local_grpc_token") == "dpapi-test-token-value"
    # Stored ciphertext must not contain plaintext.
    files = list((tmp_path / "secrets").glob("*.dpapi"))
    assert len(files) == 1
    assert b"dpapi-test-token-value" not in files[0].read_bytes()
    store.delete_secret("local_grpc_token")
    assert not store.exists("local_grpc_token")
