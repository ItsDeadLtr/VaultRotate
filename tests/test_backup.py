import pytest
from lock_platform_helpers import assert_private_file_permissions

from vaultrotate.core.models import Credential
from vaultrotate.storage.backup import backup_vault
from vaultrotate.storage.credentials import CredentialStore
from vaultrotate.storage.vault import Vault

PASSWORD = "Dummy-Backup-Master-Password!"


@pytest.fixture
def vault(tmp_path):
    vault = Vault(tmp_path / "vault.db")
    vault.create(PASSWORD)
    return vault


def test_create_backup(vault, tmp_path):
    destination = tmp_path / "backup.vault"

    assert backup_vault(vault, destination) == destination
    assert destination.exists()


def test_backup_unlock(vault, tmp_path):
    destination = tmp_path / "backup.vault"
    backup_vault(vault, destination)

    restored = Vault(destination)

    assert restored.unlock(PASSWORD)


def test_locked_backup(vault, tmp_path):
    vault.lock()

    with pytest.raises(PermissionError):
        backup_vault(vault, tmp_path / "backup.vault")


def test_prevent_overwrite(vault, tmp_path):
    destination = tmp_path / "backup.vault"
    destination.write_bytes(b"existing backup")

    with pytest.raises(FileExistsError):
        backup_vault(vault, destination)

    assert destination.read_bytes() == b"existing backup"


def test_prevent_self_overwrite(vault):
    with pytest.raises(ValueError):
        backup_vault(vault, vault.path)


def test_backup_credentials(vault, tmp_path):
    credential = Credential(
        name="Dummy Account",
        url="https://example.invalid",
        username="dummy-user",
        password="Dummy-Backup-Test-123!",
    )

    CredentialStore(vault).add(credential)

    destination = tmp_path / "backup.vault"
    backup_vault(vault, destination)

    restored = Vault(destination)
    assert restored.unlock(PASSWORD)

    result = CredentialStore(restored).get(credential.id)

    assert result is not None
    assert result.password.get_secret_value() == (
        "Dummy-Backup-Test-123!"
    )


def test_backup_remains_encrypted(vault, tmp_path):
    CredentialStore(vault).add(
        Credential(
            name="Dummy Account",
            url="https://example.invalid",
            username="dummy-user",
            password="Dummy-Backup-Test-123!",
        )
    )

    destination = tmp_path / "backup.vault"
    backup_vault(vault, destination)

    assert b"Dummy-Backup-Test-123!" not in (
        destination.read_bytes()
    )



def test_backup_permissions(vault, tmp_path):
    destination = tmp_path / "backup.vault"
    backup_vault(vault, destination)
    assert_private_file_permissions(destination)


def test_backup_flush_failure_does_not_publish(vault, tmp_path, monkeypatch):
    destination = tmp_path / "backup.vault"

    def fail_flush(fd):
        raise OSError("Simulated flush failure")

    monkeypatch.setattr("vaultrotate.storage.backup.os.fsync", fail_flush)
    with pytest.raises(OSError, match="Simulated flush failure"):
        backup_vault(vault, destination)
    assert not destination.exists()
    assert not list(tmp_path.glob(".vaultrotate-*"))
