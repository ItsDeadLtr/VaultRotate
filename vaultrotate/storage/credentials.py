import json
import sqlite3

from contextlib import closing
from datetime import datetime, timezone

from vaultrotate.core.models import Credential
from vaultrotate.security.encryption import (
    encrypt,
    decrypt,
)


class CredentialStore:

    def __init__(self, vault):
        self.vault = vault

    def _require_key(self):
        if not self.vault.is_unlocked:
            raise PermissionError(
                "The vault is locked."
            )

        return self.vault._key

    def _aad(self, credential_id):
        return (
            f"VaultRotate-Credential-v1:{credential_id}"
        ).encode("utf-8")

    def _serialize(self, credential):
        data = credential.model_dump(mode="json")

        data["password"] = (
            credential.password.get_secret_value()
        )

        data["notes"] = (
            credential.notes.get_secret_value()
        )

        return json.dumps(data).encode("utf-8")

    def add(self, credential):
        key = self._require_key()

        encrypted_data = encrypt(
            self._serialize(credential),
            key,
            self._aad(credential.id),
        )

        with closing(
            sqlite3.connect(self.vault.path)
        ) as connection:
            with connection:
                connection.execute(
                    """
                    INSERT INTO credentials
                    (id, encrypted_data)
                    VALUES (?, ?)
                    """,
                    (
                        credential.id,
                        encrypted_data,
                    ),
                )

        return credential.id

    def get(self, credential_id):
        key = self._require_key()

        with closing(
            sqlite3.connect(self.vault.path)
        ) as connection:
            row = connection.execute(
                """
                SELECT encrypted_data
                FROM credentials
                WHERE id = ?
                """,
                (credential_id,),
            ).fetchone()

        if row is None:
            return None

        plaintext = decrypt(
            row[0],
            key,
            self._aad(credential_id),
        )

        credential = Credential.model_validate_json(
            plaintext
        )

        if credential.id != credential_id:
            raise ValueError(
                "Credential identity mismatch."
            )

        return credential

    def update(self, credential):
        key = self._require_key()

        credential = credential.model_copy(
            update={
                "updated_at": datetime.now(
                    timezone.utc
                )
            }
        )

        encrypted_data = encrypt(
            self._serialize(credential),
            key,
            self._aad(credential.id),
        )

        with closing(
            sqlite3.connect(self.vault.path)
        ) as connection:
            with connection:
                cursor = connection.execute(
                    """
                    UPDATE credentials
                    SET encrypted_data = ?
                    WHERE id = ?
                    """,
                    (
                        encrypted_data,
                        credential.id,
                    ),
                )

                if cursor.rowcount != 1:
                    raise KeyError(
                        "Credential not found."
                    )

    def delete(self, credential_id):
        self._require_key()

        with closing(
            sqlite3.connect(self.vault.path)
        ) as connection:
            with connection:
                cursor = connection.execute(
                    """
                    DELETE FROM credentials
                    WHERE id = ?
                    """,
                    (credential_id,),
                )

                return cursor.rowcount == 1

    def count(self):
        self._require_key()

        with closing(
            sqlite3.connect(self.vault.path)
        ) as connection:
            return connection.execute(
                "SELECT COUNT(*) FROM credentials"
            ).fetchone()[0]
