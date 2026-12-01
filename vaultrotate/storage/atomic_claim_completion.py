from datetime import datetime, timezone

from vaultrotate.core.rotation import RotationState

from vaultrotate.storage.execution_claim import (
    ExecutionClaimStore,
)

from vaultrotate.storage.execution_transaction import (
    require_execution_owner,
)

from vaultrotate.storage.lifecycle_transaction import (
    require_claim_ciphertext,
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

from vaultrotate.storage.intervention_guard import (
    require_no_pending_intervention,
)


class AtomicClaimCompletionError(RuntimeError):
    pass


def complete_execution_claim(
    connection,
    journal,
    repository,
    versions,
    lease,
    original_claim,
    original_ciphertext,
    completed_task,
):

    try:

        if not connection.in_transaction:

            raise AtomicClaimCompletionError(
                "Active completion transaction required."
            )

        require_execution_owner(
            journal,
            lease,
        )

        claims = ExecutionClaimStore(
            journal,
            repository,
            versions,
        )

        key = journal._require_key()

        current = claims.require_current(
            connection,
            lease,
            completed_task.id,
            completed_task.account_id,
        )

        if current != original_claim:

            raise AtomicClaimCompletionError(
                "Execution claim identity changed."
            )

        if (
            require_claim_ciphertext(connection)
            != original_ciphertext
        ):

            raise AtomicClaimCompletionError(
                "Execution claim ciphertext changed."
            )

        persisted_task = claims._require_task(
            connection,
            completed_task.id,
        )

        if (
            persisted_task != completed_task
            or persisted_task.state
            != RotationState.COMPLETED
        ):

            raise AtomicClaimCompletionError(
                "Completed rotation state could not be validated."
            )

        recovery = connection.execute(
            """
            SELECT 1
            FROM recovery_journal
            WHERE task_id = ?
               OR account_id = ?
            """,
            (
                completed_task.id,
                completed_task.account_id,
            ),
        ).fetchone()

        if recovery is not None:

            raise AtomicClaimCompletionError(
                "Completed rotation contains recovery information."
            )

        require_no_pending_intervention(
            connection,
            key,
            completed_task.id,
            completed_task.account_id,
        )

        existing = read_resolution(
            connection,
            key,
            current.execution_id,
        )

        if existing is not None:

            raise AtomicClaimCompletionError(
                "Execution claim has already been resolved."
            )

        resolved_at = max(
            datetime.now(timezone.utc),
            current.created_at,
            completed_task.updated_at,
        )

        history = ClaimResolutionRecord(
            execution_id=current.execution_id,
            task_id=current.task_id,
            account_id=current.account_id,
            claim_fingerprint=fingerprint_ciphertext(
                original_ciphertext
            ),
            outcome=(
                ClaimResolutionOutcome.COMPLETED_PRESERVED
            ),
            resulting_state=RotationState.COMPLETED,
            resolved_at=resolved_at,
        )

        # Delete only the exact authenticated claim.
        # The deletion remains uncommitted.

        deleted = connection.execute(
            """
            DELETE FROM execution_claims
            WHERE id = 1
              AND encrypted_data = ?
            """,
            (original_ciphertext,),
        )

        if deleted.rowcount != 1:

            raise AtomicClaimCompletionError(
                "Execution claim removal failed."
            )

        require_no_execution_claim(
            connection
        )

        insert_resolution(
            connection,
            key,
            history,
        )

        persisted_history = read_resolution(
            connection,
            key,
            current.execution_id,
        )

        if persisted_history != history:

            raise AtomicClaimCompletionError(
                "Execution resolution history validation failed."
            )

        verify_rotation_integrity(
            connection,
            key,
        )

        require_no_execution_claim(
            connection
        )

        require_execution_owner(
            journal,
            lease,
        )

        return history

    except AtomicClaimCompletionError:

        raise

    except Exception:

        raise AtomicClaimCompletionError(
            "Atomic execution completion failed. "
            "Recovery information has been preserved."
        ) from None
