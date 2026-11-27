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

    def defer(
        self,
        task_id,
        challenge_type,
        stage,
        mode,
    ):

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

            if row is None:
                raise RotationDeferralError(
                    "Rotation task not found."
                )

            task = self._repository._deserialize(row)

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

        return intervention
