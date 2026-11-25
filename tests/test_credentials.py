import pytest

from pydantic import SecretStr

from vaultrotate.core.models import Credential
from vaultrotate.storage.vault import Vault
from vaultrotate.storage.credentials import (
    CredentialStore,
)


@pytest.fixture
def store(tmp_path):
    vault = Vault(tmp_path / "credentials.db")
    vault.create("Dummy-Master-Password-2026!")
    return CredentialStore(vault)


@pytest.fixture
def credential():
    return Credential(
        name="Example Test Account",
        url="https://example.invalid",
        username="dummy@example.invalid",
        password=SecretStr("Dummy-Password-123!"),
        notes=SecretStr("Dummy private notes"),
    )


def test_add_credential(store, credential):
    credential_id = store.add(credential)

    assert credential_id == credential.id
    assert store.count() == 1


def test_read_credential(store, credential):
    store.add(credential)

    result = store.get(credential.id)

    assert result.username == credential.username

    assert (
        result.password.get_secret_value()
        == credential.password.get_secret_value()
    )


def test_update_credential(store, credential):
    store.add(credential)

    credential.password = SecretStr(
        "New-Dummy-Password-456!"
    )

    store.update(credential)

    result = store.get(credential.id)

    assert result.password.get_secret_value() == (
        "New-Dummy-Password-456!"
    )


def test_delete_credential(store, credential):
    store.add(credential)

    assert store.delete(credential.id)
    assert store.count() == 0
    assert store.get(credential.id) is None


def test_locked_vault(store, credential):
    store.add(credential)
    store.vault.lock()

    with pytest.raises(PermissionError):
        store.get(credential.id)

    with pytest.raises(PermissionError):
        store.add(credential)

    with pytest.raises(PermissionError):
        store.update(credential)

    with pytest.raises(PermissionError):
        store.delete(credential.id)

    with pytest.raises(PermissionError):
        store.count()


def test_no_plaintext_credentials(store, credential):
    store.add(credential)

    raw_database = store.vault.path.read_bytes()

    assert b"Dummy-Password-123!" not in raw_database
    assert b"dummy@example.invalid" not in raw_database
    assert b"example.invalid" not in raw_database
    assert b"Dummy private notes" not in raw_database


def test_credential_persistence(store, credential):
    store.add(credential)

    path = store.vault.path
    store.vault.lock()

    reopened = Vault(path)

    assert reopened.unlock(
        "Dummy-Master-Password-2026!"
    )

    reopened_store = CredentialStore(reopened)

    result = reopened_store.get(credential.id)

    assert result is not None

    assert result.password.get_secret_value() == (
        "Dummy-Password-123!"
    )


def test_missing_credential(store):
    assert store.get("missing-id") is None


def test_empty_vault(store):
    assert store.count() == 0
