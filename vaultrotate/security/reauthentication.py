import hmac
import sqlite3

from contextlib import closing

from vaultrotate.security.encryption import derive_key
from vaultrotate.storage.credentials import CredentialStore


def reauthenticate(vault, password: str) -> bool:
    if not vault.is_unlocked:
        return False

    if not isinstance(password, str) or not password:
        return False

    try:
        active_key = CredentialStore(vault)._require_key()

        uri = vault.path.resolve().as_uri() + "?mode=ro"

        with closing(
            sqlite3.connect(uri, uri=True)
        ) as connection:

            connection.execute("PRAGMA query_only = ON")

            result = connection.execute(
                "SELECT value FROM metadata WHERE name = ?",
                ("salt",),
            ).fetchone()

        if result is None:
            return False

        salt = result[0]

        if not isinstance(salt, bytes) or len(salt) != 32:
            return False

        candidate_key = derive_key(password, salt)

        if not vault.is_unlocked:
            return False

        current_key = CredentialStore(vault)._require_key()

        return (
            hmac.compare_digest(active_key, current_key)
            and hmac.compare_digest(candidate_key, current_key)
        )

    except Exception:
        return False
