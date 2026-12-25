from vaultrotate.storage.cancellation_guard import (
    require_no_execution_claim,
    CancellationGuardError,
)

from vaultrotate.core.rotation import RotationState


class RotationStateGuardError(RuntimeError):
    pass


def require_generic_transition_allowed(
    connection,
    previous,
    updated,
):

    if not connection.in_transaction:
        raise RotationStateGuardError(
            "Rotation state checks require "
            "an active transaction."
        )

    if (
        previous.state != RotationState.PENDING
        or updated.state not in {
            RotationState.CANCELLED,
            RotationState.FAILED,
        }
    ):

        raise RotationStateGuardError(
            "This transition requires the protected "
            "rotation lifecycle."
        )

    try:
        require_no_execution_claim(connection)

    except CancellationGuardError as error:
        raise RotationStateGuardError(
            str(error)
        ) from None

    recovery = connection.execute(
        """
        SELECT 1
        FROM recovery_journal
        WHERE task_id = ?
           OR account_id = ?
        """,
        (
            previous.id,
            previous.account_id,
        ),
    ).fetchone()

    if recovery is not None:

        raise RotationStateGuardError(
            "Unresolved recovery data prevents "
            "cancellation or failure."
        )


def require_legacy_commit_allowed(
    connection,
    task,
):

    if not connection.in_transaction:

        raise RotationStateGuardError(
            "Credential commit checks require "
            "an active transaction."
        )

    exists = connection.execute(
        """
        SELECT 1
        FROM sqlite_master
        WHERE type = 'table'
          AND name = 'rotation_tasks'
        """
    ).fetchone()

    if exists is None:
        return

    active = connection.execute(
        """
        SELECT 1
        FROM rotation_tasks
        WHERE id = ?
           OR (
               account_id = ?
               AND state NOT IN (?, ?, ?, ?)
           )
        """,
        (
            task.id,
            task.account_id,
            RotationState.MANUALLY_RECONCILED.value,
            RotationState.COMPLETED.value,
            RotationState.CANCELLED.value,
            RotationState.FAILED.value,
        ),
    ).fetchone()

    if active is not None:

        raise RotationStateGuardError(
            "Persistent rotations require the "
            "atomic persistent rotation committer."
        )
