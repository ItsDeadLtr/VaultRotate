import sqlite3

from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag

from vaultrotate.core.models import Credential
from vaultrotate.security.encryption import derive_key, decrypt
from vaultrotate.storage.vault import Vault


@dataclass(frozen=True)
class BackupReport:
    valid: bool
    credentials: int
    message: str


def verify_backup(
    path: Path,
    password: str,
) -> BackupReport:

    path = Path(path).expanduser().resolve()

    if not path.is_file():
        return BackupReport(
            False, 0, "Backup file not found."
        )

    if not password:
        return BackupReport(
            False, 0, "Master password is required."
        )

    try:
        uri = path.as_uri() + "?mode=ro"

        with closing(
            sqlite3.connect(uri, uri=True)
        ) as connection:

            connection.execute("PRAGMA query_only = ON")
            connection.execute("PRAGMA trusted_schema = OFF")

            integrity = connection.execute(
                "PRAGMA integrity_check"
            ).fetchall()

            if integrity != [("ok",)]:
                return BackupReport(
                    False, 0,
                    "Database integrity check failed."
                )

            metadata = dict(
                connection.execute(
                    "SELECT name, value FROM metadata"
                ).fetchall()
            )

            if not {"salt", "verifier"}.issubset(metadata):
                return BackupReport(
                    False, 0,
                    "Missing vault metadata."
                )

            key = derive_key(
                password,
                metadata["salt"],
            )

            verifier = decrypt(
                metadata["verifier"],
                key,
                Vault.AAD,
            )

            if verifier != Vault.VERIFIER:
                return BackupReport(
                    False, 0,
                    "Vault authentication failed."
                )

            count = 0

            rows = connection.execute(
                "SELECT id, encrypted_data FROM credentials"
            )

            for credential_id, encrypted_data in rows:

                aad = (
                    f"VaultRotate-Credential-v1:{credential_id}"
                ).encode("utf-8")

                plaintext = decrypt(
                    encrypted_data,
                    key,
                    aad,
                )

                credential = Credential.model_validate_json(
                    plaintext
                )

                if credential.id != credential_id:
                    return BackupReport(
                        False, 0,
                        "Credential identity mismatch."
                    )

                count += 1

            return BackupReport(
                True,
                count,
                "Backup verified successfully."
            )

    except InvalidTag:
        return BackupReport(
            False, 0,
            "Incorrect password or damaged encrypted data."
        )

    except Exception:
        return BackupReport(
            False, 0,
            "Invalid or unreadable vault backup."
        )
