import json

from cryptography.hazmat.primitives import hashes

from cryptography.hazmat.primitives.kdf.hkdf import (
    HKDF,
)

from vaultrotate.security.encryption import (
    encrypt,
    decrypt,
)

from vaultrotate.core.rotation_preferences import (
    RotationPreferences,
)


class RotationPreferencesStoreError(RuntimeError):
    pass


KEY_CONTEXT = (
    b"VaultRotate:rotation-preferences-key:v1"
)

AAD = (
    b"VaultRotate:rotation-preferences-record:v1"
)


def derive_preferences_key(vault_key):

    if (
        not isinstance(vault_key, bytes)
        or len(vault_key) != 32
    ):

        raise RotationPreferencesStoreError(
            "Invalid vault encryption key."
        )

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=KEY_CONTEXT,
    ).derive(vault_key)


def encrypt_preferences(vault_key, preferences):

    if not isinstance(
        preferences,
        RotationPreferences,
    ):

        raise RotationPreferencesStoreError(
            "Invalid rotation preferences."
        )

    key = derive_preferences_key(
        vault_key
    )

    plaintext = json.dumps(
        preferences.to_dict(),
        separators=(",", ":"),
    ).encode("utf-8")

    return encrypt(
        plaintext,
        key,
        AAD,
    )


def decrypt_preferences(vault_key, data):

    try:

        key = derive_preferences_key(
            vault_key
        )

        plaintext = decrypt(
            data,
            key,
            AAD,
        )

        preferences = json.loads(
            plaintext.decode("utf-8")
        )

        return RotationPreferences.from_dict(
            preferences
        )

    except Exception:

        raise RotationPreferencesStoreError(
            "Rotation preferences authentication failed."
        ) from None


class RotationPreferencesStore:

    def __init__(self, journal):

        self._journal = journal

    def initialize(self):

        with self._journal._connection() as connection:

            connection.execute(
                "BEGIN IMMEDIATE"
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS
                rotation_preferences (
                    id INTEGER PRIMARY KEY
                        CHECK (id = 1),
                    encrypted_data BLOB NOT NULL
                )
                """
            )

            existing = connection.execute(
                """
                SELECT encrypted_data
                FROM rotation_preferences
                WHERE id = 1
                """
            ).fetchone()

            key = self._journal._require_key()

            if existing is not None:

                decrypt_preferences(
                    key,
                    existing[0],
                )

                return

            encrypted_data = encrypt_preferences(
                key,
                RotationPreferences(),
            )

            connection.execute(
                """
                INSERT INTO rotation_preferences (
                    id,
                    encrypted_data
                )
                VALUES (1, ?)
                """,
                (encrypted_data,),
            )

    def load(self):

        with self._journal._connection() as connection:

            connection.execute("BEGIN")

            row = connection.execute(
                """
                SELECT encrypted_data
                FROM rotation_preferences
                WHERE id = 1
                """
            ).fetchone()

            if row is None:

                raise RotationPreferencesStoreError(
                    "Rotation preferences are missing."
                )

            return decrypt_preferences(
                self._journal._require_key(),
                row[0],
            )

    def save(self, preferences):

        if not isinstance(
            preferences,
            RotationPreferences,
        ):

            raise RotationPreferencesStoreError(
                "Invalid rotation preferences."
            )

        with self._journal._connection() as connection:

            connection.execute(
                "BEGIN IMMEDIATE"
            )

            key = self._journal._require_key()

            existing = connection.execute(
                """
                SELECT encrypted_data
                FROM rotation_preferences
                WHERE id = 1
                """
            ).fetchone()

            if existing is None:

                raise RotationPreferencesStoreError(
                    "Rotation preferences are missing."
                )

            decrypt_preferences(
                key,
                existing[0],
            )

            encrypted_data = encrypt_preferences(
                key,
                preferences,
            )

            updated = connection.execute(
                """
                UPDATE rotation_preferences
                SET encrypted_data = ?
                WHERE id = 1
                """,
                (encrypted_data,),
            )

            if updated.rowcount != 1:

                raise RotationPreferencesStoreError(
                    "Preferences update failed."
                )

        return preferences

    def reset(self):

        return self.save(
            RotationPreferences()
        )
