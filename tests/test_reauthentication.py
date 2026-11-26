import pytest

from vaultrotate.storage.vault import Vault
from vaultrotate.storage.credentials import CredentialStore
from vaultrotate.core.models import Credential
from vaultrotate.security.reauthentication import (
    reauthenticate,
)


MASTER_PASSWORD = "Dummy-Reauthentication-Password!"


@pytest.fixture
def vault(tmp_path):
    instance = Vault(tmp_path / "vault.db")
    instance.create(MASTER_PASSWORD)
    return instance


def test_correct_password(vault):
    assert reauthenticate(vault, MASTER_PASSWORD)


def test_incorrect_password(vault):
    assert not reauthenticate(
        vault,
        "IncorrectDummyPassword!",
    )


def test_empty_password(vault):
    assert not reauthenticate(vault, "")


def test_locked_vault(vault):
    vault.lock()

    assert not reauthenticate(vault, MASTER_PASSWORD)
    assert not vault.is_unlocked


def test_failed_authentication_preserves_session(vault):
    assert not reauthenticate(vault, "IncorrectPassword")
    assert vault.is_unlocked


def test_successful_authentication_preserves_session(vault):
    assert reauthenticate(vault, MASTER_PASSWORD)
    assert vault.is_unlocked


def test_database_not_modified(vault):
    original = vault.path.read_bytes()

    assert reauthenticate(vault, MASTER_PASSWORD)
    assert vault.path.read_bytes() == original


def test_credentials_remain_accessible(vault):
    credential = Credential(
        name="Dummy Account",
        url="https://example.invalid",
        username="dummy-user",
        password="DummyCredential123!",
    )

    store = CredentialStore(vault)
    store.add(credential)

    assert reauthenticate(vault, MASTER_PASSWORD)

    saved = store.get(credential.id)

    assert saved is not None
    assert saved.password == credential.password


def test_invalid_password_type(vault):
    assert not reauthenticate(vault, None)


def test_password_case_sensitivity(vault):
    assert not reauthenticate(
        vault,
        MASTER_PASSWORD.lower(),
    )
