import sqlite3
from contextlib import closing
from pathlib import Path
from threading import RLock

from cryptography.exceptions import InvalidTag

from vaultrotate.security.encryption import (
    decrypt,
    derive_key,
    encrypt,
    generate_salt,
)
from vaultrotate.storage.database import (
    get_database_path,
    initialize_database,
)


class Vault:

    VERIFIER = b"VaultRotate-Verification-v1"
    AAD = b"VaultRotate-Metadata-v1"

    def __init__(self, path: Path | None = None):

        self.path = path or get_database_path()
        self._key = None

        self._session_lock = RLock()
        self._session_epoch = 0

        initialize_database(self.path)

    @property
    def is_unlocked(self) -> bool:

        with self._session_lock:
            return self._key is not None

    @property
    def session_epoch(self) -> int:

        with self._session_lock:
            return self._session_epoch

    def session_snapshot(self) -> tuple[int, bool]:

        with self._session_lock:

            return (
                self._session_epoch,
                self._key is not None,
            )

    def is_current_session(self, epoch: int) -> bool:

        if type(epoch) is not int:
            return False

        with self._session_lock:

            return (
                self._key is not None
                and self._session_epoch == epoch
            )

    @property
    def is_initialized(self) -> bool:

        with closing(sqlite3.connect(self.path)) as connection, connection:

            result = connection.execute(
                "SELECT value FROM metadata "
                "WHERE name = 'verifier'"
            ).fetchone()

        return result is not None

    def create(self, password: str) -> None:

        with self._session_lock:

            if len(password) < 16:

                raise ValueError(
                    "Master password must contain at least "
                    "16 characters."
                )

            if self.is_initialized:
                raise RuntimeError("Vault already exists.")

            salt = generate_salt()
            key = derive_key(password, salt)

            verifier = encrypt(
                self.VERIFIER,
                key,
                self.AAD,
            )

            with closing(sqlite3.connect(self.path)) as connection, connection:

                connection.executemany(
                    "INSERT INTO metadata (name, value) "
                    "VALUES (?, ?)",
                    [
                        ("salt", salt),
                        ("verifier", verifier),
                    ],
                )

            self._key = key
            self._session_epoch += 1

    def unlock(self, password: str) -> bool:

        with self._session_lock:

            self.lock()

            if not self.is_initialized:
                return False

            with closing(sqlite3.connect(self.path)) as connection, connection:

                metadata = dict(
                    connection.execute(
                        "SELECT name, value FROM metadata"
                    ).fetchall()
                )

            key = derive_key(
                password,
                metadata["salt"],
            )

            try:

                verifier = decrypt(
                    metadata["verifier"],
                    key,
                    self.AAD,
                )

            except InvalidTag:
                return False

            if verifier != self.VERIFIER:
                return False

            self._key = key
            self._session_epoch += 1

            return True

    def lock(self) -> None:

        with self._session_lock:

            self._key = None
            self._session_epoch += 1
