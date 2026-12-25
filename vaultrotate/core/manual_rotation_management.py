from datetime import datetime, timezone

from vaultrotate.core.authentication_challenge import (
    InterventionStatus,
    ChallengeStage,
)

from vaultrotate.storage.intervention_repository import (
    decrypt_intervention,
    encrypt_intervention,
    InterventionRepositoryError,
)

from vaultrotate.storage.intervention_integrity import (
    inspect_intervention_integrity,
)
import sqlite3

from dataclasses import dataclass, replace

from vaultrotate.core.rotation import (
    RotationState,
    transition,
)

from vaultrotate.security.account_access_policy import (
    AccountOperation,
)

from vaultrotate.storage.account_policy_guard import (
    evaluate_stored_account,
    AccountPolicyGuardError,
)

from vaultrotate.storage.cancellation_guard import (
    require_no_execution_claim,
    CancellationGuardError,
)

from vaultrotate.storage.execution_transaction import (
    execution_transaction,
    ExecutionTransactionError,
)

from vaultrotate.storage.intervention_guard import (
    require_no_pending_intervention,
    InterventionGuardError,
)

from vaultrotate.storage.rotation_state_guard import (
    require_generic_transition_allowed,
    RotationStateGuardError,
)

from vaultrotate.storage.rotation_lock import (
    rotation_execution_lock,
    RotationLockError,
)

from vaultrotate.storage.rotation_repository import (
    RotationRepositoryError,
)


class ManualRotationManagementError(RuntimeError):
    pass


@dataclass(frozen=True)
class ManualCancellationResult:

    task_id: str
    account_id: str

    state: RotationState

    restriction_reason: str


class ManualRotationManager:

    def __init__(self, journal, repository):

        if repository._journal is not journal:

            raise ManualRotationManagementError(
                "Manual rotation vault session mismatch."
            )

        self._journal = journal

        self._repository = repository

        self._vault = journal._vault

    @staticmethod
    def _validate_identifier(value):

        if (
            not isinstance(value, str)
            or not value.strip()
            or len(value) > 256
        ):

            raise ManualRotationManagementError(
                "Invalid rotation identifier."
            )

    def cancel_pending(
        self,
        task_id,
        *,
        confirmed=False,
    ):

        self._validate_identifier(task_id)

        if confirmed is not True:

            raise ManualRotationManagementError(
                "Explicit cancellation confirmation required."
            )

        if not self._vault.is_unlocked:

            raise ManualRotationManagementError(
                "The vault must be unlocked."
            )

        try:

            with rotation_execution_lock(
                self._journal._path,
                vault=self._vault,
            ) as lease:

                return self._cancel_pending(
                    lease,
                    task_id,
                )

        except (
            RotationLockError,
            ExecutionTransactionError,
            RotationRepositoryError,
            sqlite3.Error,
        ):

            raise ManualRotationManagementError(
                "Unable to cancel the rotation safely."
            ) from None

    def _cancel_pending(
        self,
        lease,
        task_id,
    ):

        with execution_transaction(
            self._journal,
            lease,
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

                raise ManualRotationManagementError(
                    "Rotation task not found."
                )

            if task.state != RotationState.PENDING:

                raise ManualRotationManagementError(
                    "Only pending rotations can be "
                    "cancelled through this workflow."
                )

            try:

                decision = evaluate_stored_account(
                    connection,
                    key,
                    task.account_id,
                    AccountOperation.CHANGE_PASSWORD,
                )

            except AccountPolicyGuardError:

                raise ManualRotationManagementError(
                    "Account policy could not be authenticated."
                ) from None

            if decision.allowed:

                raise ManualRotationManagementError(
                    "This workflow is reserved for "
                    "accounts denied automated rotation."
                )

            if decision.reason is None:

                raise ManualRotationManagementError(
                    "Account restriction could not be verified."
                )

            try:

                require_no_execution_claim(
                    connection
                )

                require_no_pending_intervention(
                    connection,
                    key,
                    task.id,
                    task.account_id,
                )

                updated = transition(
                    task,
                    RotationState.CANCELLED,
                )

                updated = replace(
                    updated,
                    updated_at=max(
                        task.updated_at,
                        updated.updated_at,
                    ),
                )

                require_generic_transition_allowed(
                    connection,
                    task,
                    updated,
                )

            except (
                CancellationGuardError,
                InterventionGuardError,
                RotationStateGuardError,
            ) as error:

                raise ManualRotationManagementError(
                    str(error)
                ) from None

            result = connection.execute(
                """
                UPDATE rotation_tasks
                SET state = ?,
                    updated_at = ?
                WHERE id = ?
                  AND account_id = ?
                  AND state = ?
                  AND updated_at = ?
                  AND risk_score = ?
                  AND created_at = ?
                """,
                (
                    updated.state.value,
                    updated.updated_at.isoformat(),
                    row[0],
                    row[1],
                    row[3],
                    row[5],
                    row[2],
                    row[4],
                ),
            )

            if result.rowcount != 1:

                raise ManualRotationManagementError(
                    "Rotation task changed unexpectedly."
                )

            return ManualCancellationResult(
                task_id=task.id,
                account_id=task.account_id,
                state=updated.state,
                restriction_reason=decision.reason.value,
            )

    def dismiss_intervention(
        self,
        intervention_id,
        *,
        confirmed=False,
    ):

        self._validate_identifier(
            intervention_id
        )

        if confirmed is not True:

            raise ManualRotationManagementError(
                "Explicit dismissal confirmation required."
            )

        if not self._vault.is_unlocked:

            raise ManualRotationManagementError(
                "The vault must be unlocked."
            )

        try:

            with rotation_execution_lock(
                self._journal._path,
                vault=self._vault,
            ) as lease:

                return self._dismiss_intervention(
                    lease,
                    intervention_id,
                )

        except (
            RotationLockError,
            ExecutionTransactionError,
            RotationRepositoryError,
            InterventionRepositoryError,
            sqlite3.Error,
        ):

            raise ManualRotationManagementError(
                "Unable to dismiss the intervention safely."
            ) from None

    def _dismiss_intervention(
        self,
        lease,
        intervention_id,
    ):

        with execution_transaction(
            self._journal,
            lease,
        ) as connection:

            key = self._journal._require_key()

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

                raise ManualRotationManagementError(
                    "Authentication intervention not found."
                )

            intervention = decrypt_intervention(
                key,
                row[0],
                row[1],
                row[2],
                row[3],
            )

            if not intervention.is_pending:

                raise ManualRotationManagementError(
                    "Intervention has already been resolved."
                )

            if (
                intervention.requires_recovery
                or not intervention.is_deferred
                or intervention.stage not in {
                    ChallengeStage.LOGIN,
                    ChallengeStage.PRE_CHANGE,
                }
            ):

                raise ManualRotationManagementError(
                    "Intervention requires a different "
                    "reconciliation workflow."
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

                raise ManualRotationManagementError(
                    "Associated rotation task is missing."
                )

            if task.account_id != intervention.account_id:

                raise ManualRotationManagementError(
                    "Account identity mismatch."
                )

            if task.state != RotationState.DEFERRED:

                raise ManualRotationManagementError(
                    "Rotation task is not deferred."
                )

            integrity = inspect_intervention_integrity(
                connection,
                key,
                tasks,
            )

            if not integrity.valid:

                raise ManualRotationManagementError(
                    "Intervention consistency check failed."
                )

            try:

                decision = evaluate_stored_account(
                    connection,
                    key,
                    task.account_id,
                    AccountOperation.CHANGE_PASSWORD,
                )

            except AccountPolicyGuardError:

                raise ManualRotationManagementError(
                    "Account policy could not be authenticated."
                ) from None

            if decision.allowed:

                raise ManualRotationManagementError(
                    "This workflow is reserved for "
                    "accounts denied automated rotation."
                )

            if decision.reason is None:

                raise ManualRotationManagementError(
                    "Account restriction could not be verified."
                )

            try:

                require_no_execution_claim(
                    connection
                )

            except CancellationGuardError as error:

                raise ManualRotationManagementError(
                    str(error)
                ) from None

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

                raise ManualRotationManagementError(
                    "Unresolved recovery information exists."
                )

            now = datetime.now(timezone.utc)

            dismissed = replace(
                intervention,
                status=InterventionStatus.DISMISSED,
                updated_at=max(
                    now,
                    intervention.updated_at,
                ),
            )

            updated_task = transition(
                task,
                RotationState.CANCELLED,
            )

            updated_task = replace(
                updated_task,
                updated_at=max(
                    now,
                    task.updated_at,
                ),
            )

            encrypted_data = encrypt_intervention(
                key,
                dismissed,
            )

            result = connection.execute(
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

            if result.rowcount != 1:

                raise ManualRotationManagementError(
                    "Intervention changed unexpectedly."
                )

            original_task_row = next(
                item
                for item in task_rows
                if item[0] == task.id
            )

            result = connection.execute(
                """
                UPDATE rotation_tasks
                SET state = ?,
                    updated_at = ?
                WHERE id = ?
                  AND account_id = ?
                  AND risk_score = ?
                  AND state = ?
                  AND created_at = ?
                  AND updated_at = ?
                """,
                (
                    updated_task.state.value,
                    updated_task.updated_at.isoformat(),
                    original_task_row[0],
                    original_task_row[1],
                    original_task_row[2],
                    original_task_row[3],
                    original_task_row[4],
                    original_task_row[5],
                ),
            )

            if result.rowcount != 1:

                raise ManualRotationManagementError(
                    "Rotation task changed unexpectedly."
                )

            tasks[task.id] = updated_task

            final_integrity = inspect_intervention_integrity(
                connection,
                key,
                tasks,
            )

            if not final_integrity.valid:

                raise ManualRotationManagementError(
                    "Final intervention consistency check failed."
                )

            return ManualCancellationResult(
                task_id=task.id,
                account_id=task.account_id,
                state=updated_task.state,
                restriction_reason=decision.reason.value,
            )
