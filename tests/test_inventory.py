import pytest

from vaultrotate.core.models import Credential
from vaultrotate.storage.vault import Vault
from vaultrotate.storage.credentials import CredentialStore
from vaultrotate.storage.inventory import list_accounts


@pytest.fixture
def vault(tmp_path):
    vault = Vault(tmp_path / "inventory.db")
    vault.create("Dummy-Master-Password-2026!")
    return vault


def test_empty_inventory(vault):
    assert list_accounts(vault) == []


def test_account_listing(vault):
    store = CredentialStore(vault)

    store.add(
        Credential(
            name="Example Account",
            url="https://example.invalid",
            username="dummy-user",
            password="Dummy-Password-123!",
        )
    )

    accounts = list_accounts(vault)

    assert len(accounts) == 1
    assert accounts[0].name == "Example Account"
    assert accounts[0].username == "dummy-user"


def test_password_not_exposed(vault):
    store = CredentialStore(vault)

    store.add(
        Credential(
            name="Example",
            url="https://example.invalid",
            username="dummy-user",
            password="Dummy-Password-123!",
        )
    )

    account = list_accounts(vault)[0]

    assert not hasattr(account, "password")
    assert not hasattr(account, "notes")
    assert "Dummy-Password-123!" not in repr(account)


def test_locked_inventory(vault):
    vault.lock()

    with pytest.raises(PermissionError):
        list_accounts(vault)


def test_sorted_inventory(vault):
    store = CredentialStore(vault)

    for name in ["Zebra", "Alpha", "Bravo"]:
        store.add(
            Credential(
                name=name,
                url="https://example.invalid",
                username="dummy",
                password="Dummy-Password-123!",
            )
        )

    accounts = list_accounts(vault)

    assert [account.name for account in accounts] == [
        "Alpha",
        "Bravo",
        "Zebra",
    ]
