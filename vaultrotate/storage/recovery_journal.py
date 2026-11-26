import sqlite3

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from vaultrotate.security.recovery_crypto import (
    encrypt_recovery,
    decrypt_recovery,
    validate_identifier,
)


class RecoveryJournalError(RuntimeError):
    pass


@dataclass(frozen=True)
class RecoverySummary:
    task_id: str
    account_id: str
    created_at: str


class RecoveryJournal:

    def __init__(self, vault, database_path):
        self._vault = vault
        self._path = Path(database_path)

    def _require_key(self):
        if not self._vault.is_unlocked:
            raise RecoveryJournalError(
                "Vault must be unlocked."
            )

        key = self._vault._key

        if key is None:
            raise RecoveryJournalError(
                "Vault encryption key unavailable."
            )

        return key

    @contextmanager
    def _connection(self):
        self._require_key()

        if not self._path.is_file():
            raise RecoveryJournalError(
                "Vault database unavailable."
            )

        connection = sqlite3.connect(
            self._path.resolve().as_uri() + "?mode=rw",
            uri=True,
            timeout=10,
        )

        try:
            connection.execute(
                "PRAGMA synchronous = FULL"
            )

            connection.execute(
                "PRAGMA foreign_keys = ON"
            )

            yield connection

            connection.commit()

        except BaseException:
            connection.rollback()
            raise

        finally:
            connection.close()

    def initialize(self):
        with self._connection() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS recovery_journal (
                    task_id TEXT PRIMARY KEY NOT NULL,
                    account_id TEXT NOT NULL UNIQUE,
                    encrypted_data BLOB NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )

    def stage(
        self,
        task_id,
        account_id,
        replacement_password,
    ):
        key = self._require_key()

        encrypted_data = encrypt_recovery(
            key,
            task_id,
            account_id,
            replacement_password,
        )

        timestamp = datetime.now(
            timezone.utc
        ).isoformat()

        try:
            with self._connection() as connection:

                connection.execute(
                    "BEGIN IMMEDIATE"
                )

                connection.execute(
                    """
                    INSERT INTO recovery_journal (
                        task_id,
                        account_id,
                        encrypted_data,
                        created_at
                    )
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        task_id,
                        account_id,
                        encrypted_data,
                        timestamp,
                    ),
                )

        except sqlite3.IntegrityError:
            raise RecoveryJournalError(
                "An active recovery record already exists."
            ) from None

        return RecoverySummary(
            task_id=task_id,
            account_id=account_id,
            created_at=timestamp,
        )

    def get(self, task_id):
        key = self._require_key()

        validate_identifier(task_id)

        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT
                    account_id,
                    encrypted_data
                FROM recovery_journal
                WHERE task_id = ?
                """,
                (task_id,),
            ).fetchone()

        if row is None:
            return None

        return decrypt_recovery(
            key,
            task_id,
            row[0],
            row[1],
        )

    def list_records(self):
        with self._connection() as connection:
            rows = connection.execute(
                """
                SELECT
                    task_id,
                    account_id,
                    created_at
                FROM recovery_journal
                ORDER BY created_at, task_id
                """
            ).fetchall()

        return tuple(
            RecoverySummary(
                task_id=row[0],
                account_id=row[1],
                created_at=row[2],
            )
            for row in rows
        )

    def count(self):
        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT COUNT(*)
                FROM recovery_journal
                """
            ).fetchone()

        return row[0]

    def has_pending_recovery(self, account_id):
        validate_identifier(account_id)

        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT 1
                FROM recovery_journal
                WHERE account_id = ?
                """,
                (account_id,),
            ).fetchone()

        return row is not None
