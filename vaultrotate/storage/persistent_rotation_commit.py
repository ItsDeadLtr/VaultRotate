from contextlib import contextmanager

from vaultrotate.storage.execution_transaction import (
    execution_transaction,
)

from vaultrotate.storage.execution_claim import (
    ExecutionClaimStore,
)

from vaultrotate.storage.lifecycle_transaction import (
    require_claim_ciphertext,
)

from vaultrotate.storage.intervention_guard import (
    require_no_pending_intervention,
)

from vaultrotate.storage.atomic_claim_completion import (
    complete_execution_claim,
)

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

    @contextmanager
    def _completion_transaction(self, lease):

        try:

            with execution_transaction(
                self._journal,
                lease,
            ) as connection:

                yield connection

        except RotationCommitError:

            raise

        except Exception:

            raise RotationCommitError(
                "Protected finalization failed. "
                "Recovery information has been preserved."
            ) from None


    def finalize(self, task_id, *, lease):

        store = CredentialStore(
            self._journal._vault
        )

        with self._completion_transaction(
            lease
        ) as connection:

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
                raise RotationCommitError(
                    "Rotation task not found."
                )

            if task.state == RotationState.COMPLETED:

                raise RotationCommitError(
                    "Rotation has already been finalized."
                )

            claims = ExecutionClaimStore(
                self._journal,
                self._repository,
                self._versions,
            )

            original_claim = claims.require_current(
                connection,
                lease,
                task.id,
                task.account_id,
            )

            original_claim_ciphertext = (
                require_claim_ciphertext(connection)
            )

            require_no_pending_intervention(
                connection,
                key,
                task.id,
                task.account_id,
            )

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

            if (
                completed is None
                or completed.state != RotationState.COMPLETED
                or completed.id != task.id
                or completed.account_id != task.account_id
                or completed.created_at != task.created_at
                or completed.risk_score != task.risk_score
            ):

                raise RotationCommitError(
                    "Final rotation identity validation failed."
                )

            final_credential = connection.execute(
                '''
                SELECT encrypted_data
                FROM credentials
                WHERE id = ?
                ''',
                (task.account_id,),
            ).fetchone()

            if (
                final_credential is None
                or final_credential[0] != encrypted_data
            ):

                raise RotationCommitError(
                    "Final credential validation failed."
                )

            complete_execution_claim(
                connection,
                self._journal,
                self._repository,
                self._versions,
                lease,
                original_claim,
                original_claim_ciphertext,
                completed,
            )

            return completed
