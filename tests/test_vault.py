import pytest

from vaultrotate.storage.vault import Vault


MASTER_PASSWORD = "Dummy-Test-Password-2026!"


@pytest.fixture
def vault(tmp_path):
    return Vault(tmp_path / "test.db")


def test_new_vault(vault):
    assert not vault.is_initialized
    assert not vault.is_unlocked


def test_create_vault(vault):
    vault.create(MASTER_PASSWORD)

    assert vault.is_initialized
    assert vault.is_unlocked


def test_lock_vault(vault):
    vault.create(MASTER_PASSWORD)
    vault.lock()

    assert not vault.is_unlocked


def test_correct_password(vault):
    vault.create(MASTER_PASSWORD)
    vault.lock()

    assert vault.unlock(MASTER_PASSWORD)


def test_incorrect_password(vault):
    vault.create(MASTER_PASSWORD)
    vault.lock()

    assert not vault.unlock("incorrect-password")
    assert not vault.is_unlocked


def test_prevent_overwrite(vault):
    vault.create(MASTER_PASSWORD)

    with pytest.raises(RuntimeError):
        vault.create(MASTER_PASSWORD)


def test_weak_master_password(vault):
    with pytest.raises(ValueError):
        vault.create("123456")


def test_vault_persistence(vault):
    vault.create(MASTER_PASSWORD)
    vault.lock()

    reopened = Vault(vault.path)

    assert reopened.is_initialized
    assert reopened.unlock(MASTER_PASSWORD)


def test_failed_unlock_locks_vault(vault):
    vault.create(MASTER_PASSWORD)

    assert not vault.unlock("incorrect-password")
    assert not vault.is_unlocked


def test_no_plaintext_master_password(vault):
    vault.create(MASTER_PASSWORD)
    vault.lock()

    assert MASTER_PASSWORD.encode() not in (
        vault.path.read_bytes()
    )


def test_unlock_releases_database_handles(vault):
    vault.create(MASTER_PASSWORD)
    vault.lock()
    assert vault.unlock(MASTER_PASSWORD)

    renamed = vault.path.with_suffix(".renamed")
    vault.path.rename(renamed)
    renamed.rename(vault.path)
    assert vault.is_initialized
