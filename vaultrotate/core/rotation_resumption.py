from vaultrotate.storage.cancellation_guard import (
    require_no_execution_claim,
)

from vaultrotate.storage.account_policy_guard import (
    require_stored_account_allowed,
    AccountPolicyGuardError,
)

from vaultrotate.security.account_access_policy import (
    AccountOperation,
)

from dataclasses import replace
from datetime import datetime, timezone

from vaultrotate.core.rotation import (
    RotationState,
    transition,
)

from vaultrotate.core.authentication_challenge import (
    InterventionStatus,
    ChallengeStage,
)

from vaultrotate.storage.intervention_repository import (
    encrypt_intervention,
)

from vaultrotate.storage.intervention_integrity import (
    inspect_intervention_integrity,
)


class RotationResumptionError(RuntimeError):
    pass


class RotationResumptionController:

    def __init__(
        self,
        journal,
        repository,
        interventions,
        versions,
    ):

        if (
            repository._journal is not journal
            or interventions._journal is not journal
            or interventions._repository is not repository
            or versions._journal is not journal
            or versions._repository is not repository
        ):

            raise RotationResumptionError(
                "Rotation resumption vault session mismatch."
            )

        self._journal = journal
        self._repository = repository
        self._interventions = interventions
        self._versions = versions

    def resume(
        self,
        intervention_id,
        *,
        confirmed=False,
    ):

        if confirmed is not True:

            raise RotationResumptionError(
                "Explicit resumption confirmation required."
            )

        if (
            not isinstance(intervention_id, str)
            or not intervention_id.strip()
            or len(intervention_id) > 256
        ):

            raise RotationResumptionError(
                "Invalid intervention identifier."
            )

        with self._journal._connection() as connection:

            connection.execute("BEGIN IMMEDIATE")

            key = self._journal._require_key()

            try:

                require_no_execution_claim(
                    connection
                )

            except Exception:

                raise RotationResumptionError(
                    "An unresolved execution claim "
                    "prevents rotation resumption."
                ) from None


            row = connection.execute(
                """
                SELECT id, task_id, account_id,
                       encrypted_data
                FROM authentication_interventions
                WHERE id = ?
                """,
                (intervention_id,),
            ).fetchone()

            if row is None:

                raise RotationResumptionError(
                    "Authentication intervention not found."
                )

            intervention = (
                self._interventions._deserialize(row)
            )

            if not intervention.is_pending:

                raise RotationResumptionError(
                    "Intervention has already been resolved."
                )

            if not intervention.is_deferred:

                raise RotationResumptionError(
                    "Intervention cannot be safely resumed."
                )

            if intervention.requires_recovery:

                raise RotationResumptionError(
                    "Password recovery is required."
                )

            if intervention.stage not in {
                ChallengeStage.LOGIN,
                ChallengeStage.PRE_CHANGE,
            }:

                raise RotationResumptionError(
                    "Password change status requires review."
                )

            task_rows = connection.execute(
                """
                SELECT id, account_id, risk_score,
                       state, created_at, updated_at
                FROM rotation_tasks
                """
            ).fetchall()

            tasks = {
                item[0]: self._repository._deserialize(item)
                for item in task_rows
            }

            task = tasks.get(
                intervention.task_id
            )

            if task is None:

                raise RotationResumptionError(
                    "Associated rotation task is missing."
                )

            if task.account_id != intervention.account_id:

                raise RotationResumptionError(
                    "Account identity mismatch."
                )

            if task.state != RotationState.DEFERRED:

                raise RotationResumptionError(
                    "Rotation task is not deferred."
                )

            integrity = inspect_intervention_integrity(
                connection,
                key,
                tasks,
            )

            if not integrity.valid:

                raise RotationResumptionError(
                    "Intervention consistency check failed."
                )

            credential = connection.execute(
                """
                SELECT 1 FROM credentials
                WHERE id = ?
                """,
                (task.account_id,),
            ).fetchone()

            if credential is None:

                raise RotationResumptionError(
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

                raise RotationResumptionError(
                    "Unresolved recovery information exists."
                )

            binding = connection.execute(
                """
                SELECT 1 FROM rotation_versions
                WHERE task_id = ?
                """,
                (task.id,),
            ).fetchone()

            if binding is None:

                raise RotationResumptionError(
                    "Authenticated credential binding is missing."
                )

            self._versions.require_current(
                connection,
                task.id,
                task.account_id,
            )

            try:
                require_stored_account_allowed(
                    connection,
                    self._journal._require_key(),
                    task.account_id,
                    AccountOperation.RESUME_ROTATION,
                )

            except AccountPolicyGuardError:
                raise RotationResumptionError(
                    "Account automation is not authorized. "
                    "Existing recovery information is preserved."
                ) from None

            resolved = replace(
                intervention,
                status=InterventionStatus.RESOLVED,
                updated_at=max(
                    datetime.now(timezone.utc),
                    intervention.updated_at,
                ),
            )

            encrypted_data = encrypt_intervention(
                key,
                resolved,
            )

            updated_intervention = connection.execute(
                """
                UPDATE authentication_interventions
                SET encrypted_data = ?
                WHERE id = ?
                  AND task_id = ?
                  AND account_id = ?
                  AND encrypted_data = ?
                """,
                (
                    encrypted_data,
                    intervention.id,
                    intervention.task_id,
                    intervention.account_id,
                    row[3],
                ),
            )

            if updated_intervention.rowcount != 1:

                raise RotationResumptionError(
                    "Intervention changed unexpectedly."
                )

            updated_task = transition(
                task,
                RotationState.PENDING,
            )

            updated_rotation = connection.execute(
                """
                UPDATE rotation_tasks
                SET state = ?, updated_at = ?
                WHERE id = ?
                  AND account_id = ?
                  AND state = ?
                  AND updated_at = ?
                """,
                (
                    updated_task.state.value,
                    updated_task.updated_at.isoformat(),
                    task.id,
                    task.account_id,
                    task.state.value,
                    task.updated_at.isoformat(),
                ),
            )

            if updated_rotation.rowcount != 1:

                raise RotationResumptionError(
                    "Rotation task changed unexpectedly."
                )

        return updated_task
