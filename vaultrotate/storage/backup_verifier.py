import sqlite3

from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag

from vaultrotate.core.models import Credential

from vaultrotate.security.encryption import (
    derive_key,
    decrypt,
)

from vaultrotate.security.recovery_crypto import (
    RecoveryCryptoError,
)

from vaultrotate.storage.vault import Vault
from vaultrotate.storage.manual_rotation import verify_manual_rotation_integrity
from vaultrotate.storage.workspace_settings import read_settings

from vaultrotate.storage.backup_rotation_integrity import (
    BackupRotationIntegrityError,
    verify_rotation_integrity,
)


@dataclass(frozen=True)
class BackupReport:

    valid: bool
    credentials: int
    message: str

    rotation_tasks: int = 0
    recovery_records: int = 0
    version_bindings: int = 0
    review_required: int = 0

    @property
    def requires_attention(self):
        return self.review_required > 0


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

            connection.execute(
                "PRAGMA query_only = ON"
            )

            connection.execute(
                "PRAGMA trusted_schema = OFF"
            )

            connection.execute("BEGIN")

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
                """
                SELECT id, encrypted_data
                FROM credentials
                """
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

                del plaintext

                if credential.id != credential_id:
                    return BackupReport(
                        False, 0,
                        "Credential identity mismatch."
                    )

                del credential

                count += 1

            rotation_report = verify_rotation_integrity(
                connection,
                key,
            )

            manual_pending = verify_manual_rotation_integrity(connection, key)
            read_settings(connection, key)
            message = "Backup verified successfully."

            if rotation_report.requires_attention:
                message = (
                    "Backup verified successfully. "
                    f"{rotation_report.review_required} "
                    "rotation task(s) require review."
                )

            if manual_pending:
                message += f" {manual_pending} staged manual password change(s) require review."

            return BackupReport(
                valid=True,
                credentials=count,
                message=message,
                rotation_tasks=(
                    rotation_report.rotation_tasks
                ),
                recovery_records=(
                    rotation_report.recovery_records
                ),
                version_bindings=(
                    rotation_report.version_bindings
                ),
                review_required=(
                    rotation_report.review_required + manual_pending
                ),
            )

    except InvalidTag:

        return BackupReport(
            False, 0,
            "Incorrect password or damaged encrypted data."
        )

    except RecoveryCryptoError:

        return BackupReport(
            False, 0,
            "Recovery record authentication failed."
        )

    except BackupRotationIntegrityError as error:

        return BackupReport(
            False, 0, str(error)
        )

    except Exception:

        return BackupReport(
            False, 0,
            "Invalid or unreadable vault backup."
        )
