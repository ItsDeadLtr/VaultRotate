import sqlite3

import pytest

from vaultrotate.storage.vault import Vault
from vaultrotate.storage.backup import backup_vault
from vaultrotate.storage.backup_verifier import verify_backup
from vaultrotate.storage.credentials import CredentialStore
from vaultrotate.core.models import Credential


PASSWORD = "Dummy-Verification-Password!"


@pytest.fixture
def backup(tmp_path):
    vault = Vault(tmp_path / "original.db")
    vault.create(PASSWORD)

    CredentialStore(vault).add(
        Credential(
            name="Example Account",
            url="https://example.invalid",
            username="dummy-user",
            password="Dummy-Test-Password!",
        )
    )

    destination = tmp_path / "backup.vault"
    backup_vault(vault, destination)

    return destination


def test_valid_backup(backup):
    report = verify_backup(backup, PASSWORD)

    assert report.valid
    assert report.credentials == 1


def test_wrong_password(backup):
    report = verify_backup(
        backup, "Incorrect-Password!"
    )

    assert not report.valid


def test_missing_backup(tmp_path):
    report = verify_backup(
        tmp_path / "missing.vault",
        PASSWORD,
    )

    assert not report.valid


def test_invalid_backup(tmp_path):
    path = tmp_path / "invalid.vault"
    path.write_bytes(b"Invalid database")

    assert not verify_backup(path, PASSWORD).valid


def test_empty_password(backup):
    assert not verify_backup(backup, "").valid


def test_backup_not_modified(backup):
    original = backup.read_bytes()

    verify_backup(backup, PASSWORD)

    assert backup.read_bytes() == original


def test_tampered_credential(backup):
    with sqlite3.connect(backup) as connection:
        connection.execute(
            "UPDATE credentials SET encrypted_data = ?",
            (b"corrupted-data",),
        )

    assert not verify_backup(backup, PASSWORD).valid
