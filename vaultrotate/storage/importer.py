import sqlite3

from contextlib import closing
from dataclasses import dataclass

from vaultrotate.core.import_analyzer import analyze_import
from vaultrotate.core.import_policy import ImportDecision
from vaultrotate.core.models import Credential
from vaultrotate.security.encryption import encrypt, decrypt
from vaultrotate.storage.credentials import CredentialStore


@dataclass(frozen=True)
class ImportResult:
    imported: int
    skipped: int


class ImportBlockedError(Exception):
    pass


def import_credentials(vault, parsed_rows):
    if not vault.is_unlocked:
        raise PermissionError("The vault is locked.")

    parsed_rows = tuple(parsed_rows)

    row_numbers = [
        row.row_number for row in parsed_rows
    ]

    if len(row_numbers) != len(set(row_numbers)):
        raise ValueError("Duplicate row identifiers.")

    store = CredentialStore(vault)
    key = store._require_key()

    with closing(
        sqlite3.connect(vault.path, timeout=10)
    ) as connection:

        try:
            connection.execute("BEGIN IMMEDIATE")

            existing = []

            rows = connection.execute(
                "SELECT id, encrypted_data FROM credentials"
            )

            for credential_id, encrypted_data in rows:
                plaintext = decrypt(
                    encrypted_data,
                    key,
                    store._aad(credential_id),
                )

                credential = Credential.model_validate_json(
                    plaintext
                )

                if str(credential.id) != str(credential_id):
                    raise ValueError(
                        "Credential identity mismatch."
                    )

                existing.append(credential)

            plan = analyze_import(
                parsed_rows,
                existing,
            )

            if plan.needs_review:
                raise ImportBlockedError(
                    "Import contains unresolved conflicts "
                    "or invalid records."
                )

            decisions = {
                account.row_number: account.decision
                for account in plan.accounts
            }

            imported = 0
            skipped = 0

            for row in parsed_rows:
                decision = decisions[row.row_number]

                if decision == ImportDecision.DUPLICATE:
                    skipped += 1
                    continue

                if decision != ImportDecision.NEW:
                    raise ImportBlockedError(
                        "Unexpected import decision."
                    )

                if not vault.is_unlocked:
                    raise PermissionError("The vault is locked.")

                credential = row.credential

                plaintext = store._serialize(credential)

                encrypted_data = encrypt(
                    plaintext,
                    key,
                    store._aad(credential.id),
                )

                connection.execute(
                    """
                    INSERT INTO credentials
                    (id, encrypted_data)
                    VALUES (?, ?)
                    """,
                    (str(credential.id), encrypted_data),
                )

                imported += 1

            if not vault.is_unlocked:
                raise PermissionError("The vault is locked.")

            connection.commit()

            return ImportResult(
                imported=imported,
                skipped=skipped,
            )

        except BaseException:
            connection.rollback()
            raise
