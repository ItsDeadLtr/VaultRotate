import sqlite3

from contextlib import closing
from dataclasses import dataclass
from datetime import datetime

from vaultrotate.core.account_classification import (
    AccountCategory,
)

from vaultrotate.core.models import Credential

from vaultrotate.security.encryption import decrypt


@dataclass(frozen=True)
class AccountSummary:

    id: str
    name: str
    url: str
    username: str

    category: AccountCategory = AccountCategory.UNKNOWN

    manual_only: bool = False

    created_at: datetime | None = None


def list_accounts(vault) -> list[AccountSummary]:

    with vault._session_lock:

        if not vault.is_unlocked:

            raise PermissionError(
                "The vault is locked."
            )

        key = vault._key

        accounts = []

        with closing(
            sqlite3.connect(vault.path)
        ) as connection:

            connection.execute("BEGIN")

            rows = connection.execute(
                """
                SELECT id, encrypted_data
                FROM credentials
                ORDER BY id
                """
            ).fetchall()

            for credential_id, encrypted_data in rows:

                try:

                    plaintext = decrypt(
                        encrypted_data,
                        key,
                        (
                            f"VaultRotate-Credential-v1:"
                            f"{credential_id}"
                        ).encode("utf-8"),
                    )

                    credential = (
                        Credential.model_validate_json(
                            plaintext
                        )
                    )

                    if credential.id != credential_id:

                        raise ValueError(
                            "Credential identity mismatch."
                        )

                    accounts.append(

                        AccountSummary(
                            id=credential.id,
                            name=credential.name,
                            url=credential.url,
                            username=credential.username,
                            category=credential.category,
                            manual_only=credential.manual_only,
                            created_at=credential.created_at,
                        )

                    )

                except Exception:

                    raise ValueError(
                        "Unable to authenticate account inventory."
                    ) from None

                finally:

                    plaintext = None
                    credential = None

            connection.rollback()

        return sorted(

            accounts,

            key=lambda account: (
                account.name.casefold(),
                account.id,
            ),

        )
