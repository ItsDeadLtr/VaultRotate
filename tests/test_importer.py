import sqlite3

import pytest

from vaultrotate.core.models import Credential
from vaultrotate.core.csv_parser import ParsedRow
from vaultrotate.storage.vault import Vault
from vaultrotate.storage.credentials import CredentialStore
from vaultrotate.storage.importer import (
    import_credentials,
    ImportBlockedError,
)


@pytest.fixture
def vault(tmp_path):
    vault = Vault(tmp_path / "vault.db")
    vault.create("Dummy-Import-Master-Password!")
    return vault


def account(
    username="dummy-user",
    password="DummyPassword123!",
):
    return Credential(
        name="Dummy Account",
        url="https://example.invalid",
        username=username,
        password=password,
    )


def test_import_new_account(vault):
    credential = account()

    result = import_credentials(
        vault,
        [ParsedRow(2, credential)],
    )

    assert result.imported == 1
    assert result.skipped == 0

    saved = CredentialStore(vault).get(credential.id)

    assert saved is not None
    assert saved.password.get_secret_value() == (
        "DummyPassword123!"
    )


def test_import_multiple_accounts(vault):
    result = import_credentials(
        vault,
        [
            ParsedRow(2, account("user-one")),
            ParsedRow(3, account("user-two")),
        ],
    )

    assert result.imported == 2
    assert CredentialStore(vault).count() == 2


def test_skip_existing_duplicate(vault):
    CredentialStore(vault).add(account())

    result = import_credentials(
        vault,
        [ParsedRow(2, account())],
    )

    assert result.imported == 0
    assert result.skipped == 1
    assert CredentialStore(vault).count() == 1


def test_skip_csv_duplicate(vault):
    result = import_credentials(
        vault,
        [
            ParsedRow(2, account()),
            ParsedRow(3, account()),
        ],
    )

    assert result.imported == 1
    assert result.skipped == 1


def test_conflict_preserves_existing(vault):
    original = account()
    store = CredentialStore(vault)
    store.add(original)

    with pytest.raises(ImportBlockedError):
        import_credentials(
            vault,
            [
                ParsedRow(
                    2,
                    account(password="DifferentPassword!"),
                )
            ],
        )

    saved = store.get(original.id)

    assert store.count() == 1
    assert saved.password.get_secret_value() == (
        "DummyPassword123!"
    )


def test_invalid_record_blocks_all(vault):
    with pytest.raises(ImportBlockedError):
        import_credentials(
            vault,
            [
                ParsedRow(2, account()),
                ParsedRow(3, None, "Invalid record"),
            ],
        )

    assert CredentialStore(vault).count() == 0


def test_locked_vault(vault):
    vault.lock()

    with pytest.raises(PermissionError):
        import_credentials(
            vault,
            [ParsedRow(2, account())],
        )


def test_empty_import(vault):
    result = import_credentials(vault, [])

    assert result.imported == 0
    assert result.skipped == 0


def test_import_remains_encrypted(vault):
    import_credentials(
        vault,
        [
            ParsedRow(
                2,
                account(password="SecretDummyImport123!"),
            )
        ],
    )

    assert b"SecretDummyImport123!" not in (
        vault.path.read_bytes()
    )


def test_transaction_rollback(vault):
    first = account("user-one")
    second = account("user-two")

    second = second.model_copy(
        update={"id": first.id}
    )

    with pytest.raises(sqlite3.IntegrityError):
        import_credentials(
            vault,
            [
                ParsedRow(2, first),
                ParsedRow(3, second),
            ],
        )

    assert CredentialStore(vault).count() == 0


def test_duplicate_row_identifiers(vault):
    with pytest.raises(ValueError):
        import_credentials(
            vault,
            [
                ParsedRow(2, account("user-one")),
                ParsedRow(2, account("user-two")),
            ],
        )

    assert CredentialStore(vault).count() == 0
