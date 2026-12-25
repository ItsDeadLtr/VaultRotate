from vaultrotate.storage.credential_integrity import (
    require_authenticated_credential,
)

import hashlib
import hmac
import json

from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from vaultrotate.core.rotation import RotationState

from vaultrotate.storage.credential_version import (
    CredentialVersion,
    capture_version,
    compare_version,
    require_matching_version,
)


class RotationVersionError(RuntimeError):
    pass


KEY_CONTEXT = b"VaultRotate:rotation-version-key:v1"


@dataclass(frozen=True)
class RotationVersionBinding:

    task_id: str
    account_id: str
    fingerprint: str

    @property
    def credential_version(self):

        return CredentialVersion(
            account_id=self.account_id,
            fingerprint=self.fingerprint,
        )


def authenticate_binding(key, binding):

    derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=KEY_CONTEXT,
    ).derive(key)

    payload = json.dumps(
        [
            "VaultRotate:rotation-version:v1",
            binding.task_id,
            binding.account_id,
            binding.fingerprint,
        ],
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")

    return hmac.new(
        derived_key,
        payload,
        hashlib.sha256,
    ).digest()


class RotationVersionStore:

    def __init__(self, journal, repository):

        if repository._journal is not journal:
            raise RotationVersionError(
                "Vault session mismatch."
            )

        self._journal = journal
        self._repository = repository

    def initialize(self):

        with self._journal._connection() as connection:

            connection.execute("BEGIN IMMEDIATE")

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS
                    rotation_versions (
                        task_id TEXT PRIMARY KEY NOT NULL,
                        account_id TEXT NOT NULL,
                        fingerprint TEXT NOT NULL,
                        authentication_tag BLOB NOT NULL
                    )
                """
            )

    def bind(self, task_id):

        with self._journal._connection() as connection:

            connection.execute("BEGIN IMMEDIATE")

            key = self._journal._require_key()

            row = connection.execute(
                """
                SELECT id, account_id, risk_score,
                       state, created_at, updated_at
                FROM rotation_tasks
                WHERE id = ?
                """,
                (task_id,),
            ).fetchone()

            task = self._repository._deserialize(row)

            if task is None:
                raise RotationVersionError(
                    "Rotation task not found."
                )

            if task.state != RotationState.PENDING:
                raise RotationVersionError(
                    "Only pending rotations can be bound."
                )

            require_authenticated_credential(
                connection,
                key,
                task.account_id,
            )

            existing = self.read_binding(
                connection,
                task.id,
            )

            if existing is not None:

                if existing.account_id != task.account_id:
                    raise RotationVersionError(
                        "Rotation account identity mismatch."
                    )

                require_matching_version(
                    connection,
                    existing.credential_version,
                )

                return existing

            recovery = connection.execute(
                """
                SELECT 1
                FROM recovery_journal
                WHERE account_id = ?
                """,
                (task.account_id,),
            ).fetchone()

            if recovery is not None:
                raise RotationVersionError(
                    "Unresolved recovery record exists."
                )

            version = capture_version(
                connection,
                task.account_id,
            )

            binding = RotationVersionBinding(
                task_id=task.id,
                account_id=task.account_id,
                fingerprint=version.fingerprint,
            )

            tag = authenticate_binding(
                key,
                binding,
            )

            connection.execute(
                """
                INSERT INTO rotation_versions (
                    task_id,
                    account_id,
                    fingerprint,
                    authentication_tag
                )
                VALUES (?, ?, ?, ?)
                """,
                (
                    binding.task_id,
                    binding.account_id,
                    binding.fingerprint,
                    tag,
                ),
            )

            return binding

    def read_binding(self, connection, task_id):

        key = self._journal._require_key()

        row = connection.execute(
            """
            SELECT task_id,
                   account_id,
                   fingerprint,
                   authentication_tag
            FROM rotation_versions
            WHERE task_id = ?
            """,
            (task_id,),
        ).fetchone()

        if row is None:
            return None

        binding = RotationVersionBinding(
            task_id=row[0],
            account_id=row[1],
            fingerprint=row[2],
        )

        expected_tag = authenticate_binding(
            key,
            binding,
        )

        if not isinstance(row[3], bytes):
            raise RotationVersionError(
                "Invalid authentication tag."
            )

        if not hmac.compare_digest(
            expected_tag,
            row[3],
        ):
            raise RotationVersionError(
                "Version binding authentication failed."
            )

        return binding

    def get(self, task_id):

        with self._journal._connection() as connection:

            return self.read_binding(
                connection,
                task_id,
            )

    def compare(self, task_id):

        with self._journal._connection() as connection:

            connection.execute("BEGIN")

            binding = self.read_binding(
                connection,
                task_id,
            )

            if binding is None:
                raise RotationVersionError(
                    "Credential version binding missing."
                )

            return compare_version(
                connection,
                binding.credential_version,
            )

    def require_current(
        self,
        connection,
        task_id,
        account_id,
    ):

        binding = self.read_binding(
            connection,
            task_id,
        )

        if binding is None:
            raise RotationVersionError(
                "Credential version binding missing."
            )

        if binding.account_id != account_id:
            raise RotationVersionError(
                "Version binding identity mismatch."
            )

        require_authenticated_credential(
            connection,
            self._journal._require_key(),
            account_id,
        )

        return require_matching_version(
            connection,
            binding.credential_version,
        )
