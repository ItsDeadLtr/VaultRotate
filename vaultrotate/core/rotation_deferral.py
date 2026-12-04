from contextlib import contextmanager
from datetime import datetime, timezone

from vaultrotate.storage.execution_claim import (
    ExecutionClaimStore,
)

from vaultrotate.storage.execution_transaction import (
    execution_transaction,
)

from vaultrotate.storage.rotation_version import (
    RotationVersionStore,
)

from vaultrotate.storage.lifecycle_transaction import (
    require_claim_ciphertext,
    require_credential_ciphertext,
)

from vaultrotate.storage.credential_version import (
    fingerprint_ciphertext,
)

from vaultrotate.storage.claim_resolution_history import (
    ClaimResolutionRecord,
    ClaimResolutionOutcome,
    insert_resolution,
    read_resolution,
)

from vaultrotate.storage.cancellation_guard import (
    require_no_execution_claim,
)

from vaultrotate.storage.backup_rotation_integrity import (
    verify_rotation_integrity,
)

from vaultrotate.storage.account_policy_guard import (
    require_stored_account_allowed,
    AccountPolicyGuardError,
)

from vaultrotate.security.account_access_policy import (
    AccountOperation,
)

from vaultrotate.core.rotation import (
    RotationState,
    transition,
)

from vaultrotate.core.authentication_challenge import (
    ChallengeDisposition,
    ChallengeStage,
    create_intervention,
)

from vaultrotate.storage.intervention_repository import (
    encrypt_intervention,
)


class RotationDeferralError(RuntimeError):
    pass


class RotationDeferralController:

    def __init__(
        self,
        journal,
        repository,
        interventions,
    ):

        if (
            repository._journal is not journal
            or interventions._journal is not journal
            or interventions._repository is not repository
        ):
            raise RotationDeferralError(
                "Vault session mismatch."
            )

        self._journal = journal
        self._repository = repository
        self._interventions = interventions


    @contextmanager
    def _deferral_transaction(self, lease):

        try:

            with execution_transaction(
                self._journal,
                lease,
            ) as connection:

                yield connection

        except RotationDeferralError:

            raise

        except Exception:

            raise RotationDeferralError(
                "Atomic deferral failed. "
                "Existing information has been preserved."
            ) from None


    def defer(
        self,
        task_id,
        challenge_type,
        stage,
        mode,
        *,
        lease,
    ):

        with self._deferral_transaction(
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

            if row is None:
                raise RotationDeferralError(
                    "Rotation task not found."
                )

            task = self._repository._deserialize(row)

            versions = RotationVersionStore(
                self._journal,
                self._repository,
            )

            claims = ExecutionClaimStore(
                self._journal,
                self._repository,
                versions,
            )

            original_claim = claims.require_current(
                connection,
                lease,
                task.id,
                task.account_id,
            )

            original_claim_data = (
                require_claim_ciphertext(connection)
            )

            original_credential = (
                require_credential_ciphertext(
                    connection,
                    task.account_id,
                )
            )

            versions.require_current(
                connection,
                task.id,
                task.account_id,
            )


            if task.state != RotationState.PENDING:
                raise RotationDeferralError(
                    "Only pending rotations can "
                    "be safely deferred."
                )

            if stage not in {
                ChallengeStage.LOGIN,
                ChallengeStage.PRE_CHANGE,
            }:
                raise RotationDeferralError(
                    "Password change outcome may "
                    "require recovery."
                )

            intervention = create_intervention(
                task.id,
                task.account_id,
                challenge_type,
                stage,
                mode,
            )

            if (
                intervention.disposition
                != ChallengeDisposition.DEFER
            ):
                raise RotationDeferralError(
                    "Challenge requires a different "
                    "intervention workflow."
                )

            credential = connection.execute(
                """
                SELECT 1 FROM credentials
                WHERE id = ?
                """,
                (task.account_id,),
            ).fetchone()

            if credential is None:
                raise RotationDeferralError(
                    "Original credential is missing."
                )

            recovery = connection.execute(
                """
                SELECT 1 FROM recovery_journal
                WHERE task_id = ?
                   OR account_id = ?
                """,
                (
                    task.id,
                    task.account_id,
                ),
            ).fetchone()

            if recovery is not None:
                raise RotationDeferralError(
                    "Unresolved recovery data exists."
                )

            existing = connection.execute(
                """
                SELECT id, task_id, account_id,
                       encrypted_data
                FROM authentication_interventions
                WHERE task_id = ?
                   OR account_id = ?
                """,
                (
                    task.id,
                    task.account_id,
                ),
            ).fetchall()

            for existing_row in existing:

                previous = (
                    self._interventions._deserialize(
                        existing_row
                    )
                )

                if previous.is_pending:
                    raise RotationDeferralError(
                        "An unresolved intervention "
                        "already exists."
                    )

            try:
                require_stored_account_allowed(
                    connection,
                    self._journal._require_key(),
                    task.account_id,
                    AccountOperation.HANDLE_CHALLENGE,
                )

            except AccountPolicyGuardError:
                raise RotationDeferralError(
                    "Account automation is not authorized. "
                    "Existing recovery information is preserved."
                ) from None

            encrypted_data = encrypt_intervention(
                self._journal._require_key(),
                intervention,
            )

            connection.execute(
                """
                INSERT INTO authentication_interventions (
                    id,
                    task_id,
                    account_id,
                    encrypted_data
                )
                VALUES (?, ?, ?, ?)
                """,
                (
                    intervention.id,
                    intervention.task_id,
                    intervention.account_id,
                    encrypted_data,
                ),
            )

            updated = transition(
                task,
                RotationState.DEFERRED,
            )

            result = connection.execute(
                """
                UPDATE rotation_tasks
                SET state = ?, updated_at = ?
                WHERE id = ?
                  AND account_id = ?
                  AND state = ?
                  AND updated_at = ?
                """,
                (
                    updated.state.value,
                    updated.updated_at.isoformat(),
                    task.id,
                    task.account_id,
                    task.state.value,
                    task.updated_at.isoformat(),
                ),
            )

            if result.rowcount != 1:
                raise RotationDeferralError(
                    "Rotation state changed unexpectedly."
                )


            persisted_task = claims._require_task(
                connection,
                task.id,
            )

            if persisted_task != updated:
                raise RotationDeferralError(
                    "Final deferral state mismatch."
                )

            if persisted_task.state != RotationState.DEFERRED:
                raise RotationDeferralError(
                    "Deferred state was not persisted."
                )

            current_claim = claims.require_current(
                connection,
                lease,
                task.id,
                task.account_id,
            )

            if current_claim != original_claim:
                raise RotationDeferralError(
                    "Execution claim changed unexpectedly."
                )

            if (
                require_claim_ciphertext(connection)
                != original_claim_data
            ):
                raise RotationDeferralError(
                    "Execution claim ciphertext changed."
                )

            if (
                require_credential_ciphertext(
                    connection,
                    task.account_id,
                )
                != original_credential
            ):
                raise RotationDeferralError(
                    "Original credential changed unexpectedly."
                )

            versions.require_current(
                connection,
                task.id,
                task.account_id,
            )

            require_stored_account_allowed(
                connection,
                key,
                task.account_id,
                AccountOperation.HANDLE_CHALLENGE,
            )

            recovery = connection.execute(
                """
                SELECT 1 FROM recovery_journal
                WHERE task_id = ? OR account_id = ?
                """,
                (task.id, task.account_id),
            ).fetchone()

            if recovery is not None:
                raise RotationDeferralError(
                    "Recovery information prevents deferral."
                )

            persisted_intervention = connection.execute(
                """
                SELECT id, task_id, account_id,
                       encrypted_data
                FROM authentication_interventions
                WHERE id = ?
                """,
                (intervention.id,),
            ).fetchone()

            if persisted_intervention is None:
                raise RotationDeferralError(
                    "Intervention was not persisted."
                )

            if (
                self._interventions._deserialize(
                    persisted_intervention
                )
                != intervention
            ):
                raise RotationDeferralError(
                    "Persisted intervention mismatch."
                )

            history = ClaimResolutionRecord(
                execution_id=original_claim.execution_id,
                task_id=task.id,
                account_id=task.account_id,
                claim_fingerprint=fingerprint_ciphertext(
                    original_claim_data
                ),
                outcome=(
                    ClaimResolutionOutcome.DEFERRED_PRESERVED
                ),
                resulting_state=RotationState.DEFERRED,
                resolved_at=max(
                    datetime.now(timezone.utc),
                    original_claim.created_at,
                    persisted_task.updated_at,
                ),
            )

            deleted = connection.execute(
                """
                DELETE FROM execution_claims
                WHERE id = 1
                  AND encrypted_data = ?
                """,
                (original_claim_data,),
            )

            if deleted.rowcount != 1:
                raise RotationDeferralError(
                    "Execution claim removal failed."
                )

            require_no_execution_claim(connection)

            insert_resolution(
                connection,
                key,
                history,
            )

            if (
                read_resolution(
                    connection,
                    key,
                    history.execution_id,
                )
                != history
            ):
                raise RotationDeferralError(
                    "Deferral history validation failed."
                )

            verify_rotation_integrity(
                connection,
                key,
            )

            require_no_execution_claim(connection)

        return intervention
