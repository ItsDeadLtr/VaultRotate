from vaultrotate.storage.rotation_state_guard import (
    require_legacy_commit_allowed,
    RotationStateGuardError,
)

from datetime import datetime, timezone

from vaultrotate.core.models import Credential
from vaultrotate.core.rotation import RotationState

from vaultrotate.security.encryption import (
    encrypt,
    decrypt,
)

from vaultrotate.security.recovery_crypto import (
    decrypt_recovery,
)

from vaultrotate.storage.credentials import (
    CredentialStore,
)


class RotationCommitError(RuntimeError):
    pass


class RotationCommitter:

    def __init__(self, journal):
        self._journal = journal

    def commit(self, task):
        if task.state != RotationState.VERIFIED:
            raise RotationCommitError(
                "Replacement password must be verified "
                "before updating the vault."
            )

        key = self._journal._require_key()

        store = CredentialStore(
            self._journal._vault
        )

        with self._journal._connection() as connection:

            connection.execute(
                "BEGIN IMMEDIATE"
            )

            try:

                require_legacy_commit_allowed(
                    connection,
                    task,
                )

            except RotationStateGuardError as error:

                raise RotationCommitError(
                    str(error)
                ) from None

            recovery = connection.execute(
                """
                SELECT account_id, encrypted_data
                FROM recovery_journal
                WHERE task_id = ?
                """,
                (task.id,),
            ).fetchone()

            if recovery is None:
                raise RotationCommitError(
                    "Recovery record is missing."
                )

            if recovery[0] != task.account_id:
                raise RotationCommitError(
                    "Recovery account identity mismatch."
                )

            record = decrypt_recovery(
                key,
                task.id,
                task.account_id,
                recovery[1],
            )

            existing = connection.execute(
                """
                SELECT encrypted_data
                FROM credentials
                WHERE id = ?
                """,
                (task.account_id,),
            ).fetchone()

            if existing is None:
                raise RotationCommitError(
                    "Original credential is missing."
                )

            aad = store._aad(task.account_id)

            plaintext = decrypt(
                existing[0],
                key,
                aad,
            )

            try:
                credential = Credential.model_validate_json(
                    plaintext
                )
            finally:
                del plaintext

            if str(credential.id) != task.account_id:
                raise RotationCommitError(
                    "Credential identity mismatch."
                )

            if (
                credential.password.get_secret_value()
                == record.replacement_password.get_secret_value()
            ):
                raise RotationCommitError(
                    "Replacement matches existing password. "
                    "Manual reconciliation is required."
                )

            updated = credential.model_copy(
                update={
                    "password": record.replacement_password,
                    "updated_at": datetime.now(
                        timezone.utc
                    ),
                }
            )

            serialized = store._serialize(updated)

            try:
                encrypted_data = encrypt(
                    serialized,
                    key,
                    aad,
                )
            finally:
                del serialized

            result = connection.execute(
                """
                UPDATE credentials
                SET encrypted_data = ?
                WHERE id = ?
                """,
                (
                    encrypted_data,
                    task.account_id,
                ),
            )

            if result.rowcount != 1:
                raise RotationCommitError(
                    "Credential update failed."
                )

            result = connection.execute(
                """
                DELETE FROM recovery_journal
                WHERE task_id = ?
                AND account_id = ?
                """,
                (
                    task.id,
                    task.account_id,
                ),
            )

            if result.rowcount != 1:
                raise RotationCommitError(
                    "Recovery reconciliation failed."
                )

        # The connection context has committed successfully.
        return task.account_id
