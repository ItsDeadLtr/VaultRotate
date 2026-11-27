from vaultrotate.storage.account_policy_guard import (
    require_stored_account_allowed,
    AccountPolicyGuardError,
)

from vaultrotate.security.account_access_policy import (
    AccountOperation,
)

from vaultrotate.storage.credential_version import (
    CredentialVersionError,
)
from vaultrotate.storage.rotation_version import (
    RotationVersionStore,
    RotationVersionError,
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

from vaultrotate.storage.credentials import CredentialStore

from vaultrotate.storage.rotation_commit import (
    RotationCommitError,
)


class PersistentRotationCommitter:

    def __init__(self, journal, repository, versions):
        if repository._journal is not journal:
            raise RotationCommitError(
                "Repository and journal must share "
                "the same vault session."
            )

        self._journal = journal
        self._repository = repository
        if (
            not isinstance(versions, RotationVersionStore)
            or versions._journal is not journal
            or versions._repository is not repository
        ):
            raise RotationCommitError("Version store session mismatch.")
        self._versions = versions

    def finalize(self, task_id):
        key = self._journal._require_key()

        store = CredentialStore(
            self._journal._vault
        )

        with self._journal._connection() as connection:

            connection.execute("BEGIN IMMEDIATE")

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
                raise RotationCommitError(
                    "Rotation task not found."
                )

            if task.state == RotationState.COMPLETED:

                recovery = connection.execute(
                    """
                    SELECT 1 FROM recovery_journal
                    WHERE task_id = ?
                    """,
                    (task.id,),
                ).fetchone()

                if recovery is not None:
                    raise RotationCommitError(
                        "Completed task has unresolved "
                        "recovery data."
                    )

                return task

            if task.state != RotationState.VERIFIED:
                raise RotationCommitError(
                    "Replacement password must be "
                    "verified before finalization."
                )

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
                    "Encrypted recovery record is missing."
                )

            if recovery[0] != task.account_id:
                raise RotationCommitError(
                    "Recovery account identity mismatch."
                )

            try:

                self._versions.require_current(
                    connection,
                    task.id,
                    task.account_id,
                )

            except (
                CredentialVersionError,
                RotationVersionError,
            ):

                raise RotationCommitError(
                    "Credential version validation failed. "
                    "Recovery information has been preserved."
                ) from None

            try:
                require_stored_account_allowed(
                    connection,
                    self._journal._require_key(),
                    task.account_id,
                    AccountOperation.CHANGE_PASSWORD,
                )

            except AccountPolicyGuardError:
                raise RotationCommitError(
                    "Account automation is not authorized. "
                    "Existing recovery information is preserved."
                ) from None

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

            timestamp = datetime.now(timezone.utc)

            updated = credential.model_copy(
                update={
                    "password": record.replacement_password,
                    "updated_at": timestamp,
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

            result = connection.execute(
                """
                UPDATE rotation_tasks
                SET state = ?,
                    updated_at = ?
                WHERE id = ?
                  AND state = ?
                  AND account_id = ?
                """,
                (
                    RotationState.COMPLETED.value,
                    timestamp.isoformat(),
                    task.id,
                    RotationState.VERIFIED.value,
                    task.account_id,
                ),
            )

            if result.rowcount != 1:
                raise RotationCommitError(
                    "Rotation state update failed."
                )

            completed_row = connection.execute(
                """
                SELECT id, account_id, risk_score,
                       state, created_at, updated_at
                FROM rotation_tasks
                WHERE id = ?
                """,
                (task.id,),
            ).fetchone()

            completed = self._repository._deserialize(
                completed_row
            )

        return completed
