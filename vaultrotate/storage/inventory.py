import sqlite3

from contextlib import closing
from dataclasses import dataclass

from vaultrotate.storage.credentials import CredentialStore


@dataclass(frozen=True)
class AccountSummary:
    id: str
    name: str
    url: str
    username: str


def list_accounts(vault) -> list[AccountSummary]:
    if not vault.is_unlocked:
        raise PermissionError("The vault is locked.")

    store = CredentialStore(vault)

    with closing(sqlite3.connect(vault.path)) as connection:
        rows = connection.execute(
            "SELECT id FROM credentials ORDER BY id"
        ).fetchall()

    accounts = []

    for (credential_id,) in rows:
        credential = store.get(credential_id)

        if credential is None:
            continue

        accounts.append(
            AccountSummary(
                id=credential.id,
                name=credential.name,
                url=credential.url,
                username=credential.username,
            )
        )

    return sorted(
        accounts,
        key=lambda account: account.name.casefold(),
    )
