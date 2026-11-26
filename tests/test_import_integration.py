import pytest

from vaultrotate.core.csv_parser import parse_csv
from vaultrotate.storage.vault import Vault
from vaultrotate.storage.credentials import CredentialStore
from vaultrotate.storage.importer import (
    import_credentials,
    ImportBlockedError,
)
from vaultrotate.storage.inventory import list_accounts
from vaultrotate.storage.backup import backup_vault
from vaultrotate.storage.backup_verifier import verify_backup


MASTER_PASSWORD = "Dummy-Integration-Master-Password!"

HEADER = "name,url,username,password,note\n"

ROW = (
    "Demo Account,https://example.invalid,"
    "dummy-user,SecretDummy2026!,Test note\n"
)


@pytest.fixture
def vault(tmp_path):
    instance = Vault(tmp_path / "vault.db")
    instance.create(MASTER_PASSWORD)
    return instance


def make_csv(tmp_path, content):
    path = tmp_path / "credentials.csv"
    path.write_text(
        HEADER + content,
        encoding="utf-8",
    )
    return path


def test_csv_to_encrypted_vault(vault, tmp_path):
    path = make_csv(tmp_path, ROW)

    result = import_credentials(
        vault,
        parse_csv(path),
    )

    assert result.imported == 1
    assert CredentialStore(vault).count() == 1


def test_repeated_csv_import(vault, tmp_path):
    path = make_csv(tmp_path, ROW)

    import_credentials(vault, parse_csv(path))

    result = import_credentials(
        vault,
        parse_csv(path),
    )

    assert result.imported == 0
    assert result.skipped == 1
    assert CredentialStore(vault).count() == 1


def test_conflicting_csv_preserves_vault(vault, tmp_path):
    path = make_csv(tmp_path, ROW)

    import_credentials(vault, parse_csv(path))

    path = make_csv(
        tmp_path,
        ROW.replace(
            "SecretDummy2026!",
            "DifferentDummy2026!",
        ),
    )

    with pytest.raises(ImportBlockedError):
        import_credentials(
            vault,
            parse_csv(path),
        )

    store = CredentialStore(vault)
    account = list_accounts(vault)[0]
    saved = store.get(account.id)

    assert store.count() == 1
    assert saved.password.get_secret_value() == (
        "SecretDummy2026!"
    )


def test_invalid_csv_blocks_transaction(vault, tmp_path):
    path = make_csv(
        tmp_path,
        ROW + "Invalid,invalid-url,user,Dummy123!,\n",
    )

    with pytest.raises(ImportBlockedError):
        import_credentials(
            vault,
            parse_csv(path),
        )

    assert CredentialStore(vault).count() == 0


def test_import_survives_lock_unlock(vault, tmp_path):
    path = make_csv(tmp_path, ROW)

    import_credentials(vault, parse_csv(path))

    vault.lock()

    assert not vault.is_unlocked
    assert vault.unlock(MASTER_PASSWORD)
    assert CredentialStore(vault).count() == 1


def test_import_survives_reopening(vault, tmp_path):
    path = make_csv(tmp_path, ROW)

    import_credentials(vault, parse_csv(path))

    vault.lock()

    reopened = Vault(vault.path)

    assert reopened.unlock(MASTER_PASSWORD)
    assert CredentialStore(reopened).count() == 1


def test_imported_credentials_encrypted(vault, tmp_path):
    path = make_csv(tmp_path, ROW)

    import_credentials(vault, parse_csv(path))

    contents = vault.path.read_bytes()

    assert b"SecretDummy2026!" not in contents
    assert b"dummy-user" not in contents
    assert b"https://example.invalid" not in contents
    assert b"Test note" not in contents


def test_imported_credentials_backup(vault, tmp_path):
    path = make_csv(tmp_path, ROW)

    import_credentials(vault, parse_csv(path))

    destination = tmp_path / "backup.vault"

    backup_vault(vault, destination)

    report = verify_backup(
        destination,
        MASTER_PASSWORD,
    )

    assert report.valid
    assert report.credentials == 1


def test_import_preserves_notes(vault, tmp_path):
    path = make_csv(tmp_path, ROW)

    import_credentials(vault, parse_csv(path))

    account = list_accounts(vault)[0]
    saved = CredentialStore(vault).get(account.id)

    assert saved.notes.get_secret_value() == (
        "Test note"
    )


def test_locked_vault_rejects_import(vault, tmp_path):
    path = make_csv(tmp_path, ROW)

    rows = parse_csv(path)

    vault.lock()

    with pytest.raises(PermissionError):
        import_credentials(vault, rows)
