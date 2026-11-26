import csv
import stat

import pytest

from vaultrotate.core.models import Credential
from vaultrotate.core.csv_parser import parse_csv
from vaultrotate.storage.vault import Vault
from vaultrotate.storage.credentials import CredentialStore
from vaultrotate.storage.exporter import export_credentials
from vaultrotate.storage.importer import import_credentials


MASTER_PASSWORD = "Dummy-Export-Master-Password!"


@pytest.fixture
def vault(tmp_path):
    instance = Vault(tmp_path / "vault.db")
    instance.create(MASTER_PASSWORD)
    return instance


def add_account(vault):
    credential = Credential(
        name="Dummy Account",
        url="https://example.invalid",
        username="dummy-user",
        password=" DummyPassword2026! ",
        notes="Test note, with comma",
    )

    CredentialStore(vault).add(credential)

    return credential


def test_export_credentials(vault, tmp_path):
    add_account(vault)

    destination = tmp_path / "export.csv"

    result = export_credentials(vault, destination)

    assert result.exported == 1
    assert destination.exists()


def test_export_csv_format(vault, tmp_path):
    add_account(vault)

    destination = tmp_path / "export.csv"
    export_credentials(vault, destination)

    with destination.open(
        encoding="utf-8",
        newline="",
    ) as file:
        reader = csv.DictReader(file)
        rows = list(reader)

    assert reader.fieldnames == [
        "name",
        "url",
        "username",
        "password",
        "note",
    ]

    assert len(rows) == 1


def test_export_preserves_password(vault, tmp_path):
    add_account(vault)

    destination = tmp_path / "export.csv"
    export_credentials(vault, destination)

    credential = parse_csv(destination)[0].credential

    assert credential.password.get_secret_value() == (
        " DummyPassword2026! "
    )


def test_export_preserves_notes(vault, tmp_path):
    add_account(vault)

    destination = tmp_path / "export.csv"
    export_credentials(vault, destination)

    credential = parse_csv(destination)[0].credential

    assert credential.notes.get_secret_value() == (
        "Test note, with comma"
    )


def test_locked_vault_export(vault, tmp_path):
    vault.lock()

    destination = tmp_path / "export.csv"

    with pytest.raises(PermissionError):
        export_credentials(vault, destination)

    assert not destination.exists()


def test_prevent_export_overwrite(vault, tmp_path):
    destination = tmp_path / "export.csv"
    destination.write_text("Existing file")

    with pytest.raises(FileExistsError):
        export_credentials(vault, destination)

    assert destination.read_text() == "Existing file"


def test_invalid_extension(vault, tmp_path):
    with pytest.raises(ValueError):
        export_credentials(
            vault,
            tmp_path / "export.txt",
        )


def test_empty_vault_export(vault, tmp_path):
    destination = tmp_path / "export.csv"

    result = export_credentials(vault, destination)

    assert result.exported == 0
    assert parse_csv(destination) == ()


def test_export_permissions(vault, tmp_path):
    add_account(vault)

    destination = tmp_path / "export.csv"
    export_credentials(vault, destination)

    permissions = stat.S_IMODE(
        destination.stat().st_mode
    )

    assert permissions == 0o600


def test_export_import_roundtrip(vault, tmp_path):
    original = add_account(vault)

    destination = tmp_path / "export.csv"
    export_credentials(vault, destination)

    restored = Vault(tmp_path / "restored.db")
    restored.create(MASTER_PASSWORD)

    rows = parse_csv(destination)

    result = import_credentials(restored, rows)

    assert result.imported == 1

    credential = CredentialStore(restored).get(
        rows[0].credential.id
    )

    assert credential.name == original.name
    assert credential.url == original.url
    assert credential.username == original.username
    assert credential.password == original.password
    assert credential.notes == original.notes
