from contextlib import contextmanager

from vaultrotate.core.rotation import RotationState

from vaultrotate.security.account_access_policy import (
    AccountOperation,
)

from vaultrotate.security.recovery_crypto import (
    decrypt_recovery,
)

from vaultrotate.storage.execution_claim import (
    ExecutionClaimStore,
)

from vaultrotate.storage.execution_guard import (
    protected_execution,
)

from vaultrotate.storage.account_policy_guard import (
    require_stored_account_allowed,
)

from vaultrotate.storage.intervention_guard import (
    require_no_pending_intervention,
)


class LifecycleTransactionError(RuntimeError):
    pass


RECOVERY_STATES = frozenset({
    RotationState.GENERATED,
    RotationState.RECOVERY_REQUIRED,
    RotationState.CHANGED,
    RotationState.VERIFIED,
})


LIFECYCLE_OPERATIONS = {
    (
        RotationState.PENDING,
        RotationState.GENERATED,
    ): AccountOperation.CHANGE_PASSWORD,

    (
        RotationState.GENERATED,
        RotationState.RECOVERY_REQUIRED,
    ): AccountOperation.CHANGE_PASSWORD,

    (
        RotationState.RECOVERY_REQUIRED,
        RotationState.CHANGED,
    ): AccountOperation.CHANGE_PASSWORD,

    (
        RotationState.CHANGED,
        RotationState.VERIFIED,
    ): AccountOperation.VERIFY_PASSWORD,

    (
        RotationState.RECOVERY_REQUIRED,
        RotationState.VERIFIED,
    ): AccountOperation.VERIFY_PASSWORD,
}


def require_claim_ciphertext(connection):

    rows = connection.execute(
        """
        SELECT id, encrypted_data
        FROM execution_claims
        """
    ).fetchall()

    if (
        len(rows) != 1
        or type(rows[0][0]) is not int
        or rows[0][0] != 1
        or not isinstance(rows[0][1], bytes)
    ):

        raise LifecycleTransactionError(
            "Persistent execution claim storage is invalid."
        )

    return rows[0][1]


def validate_recovery_state(
    connection,
    key,
    task,
):

    rows = connection.execute(
        """
        SELECT task_id, account_id, encrypted_data
        FROM recovery_journal
        WHERE task_id = ?
           OR account_id = ?
        """,
        (
            task.id,
            task.account_id,
        ),
    ).fetchall()

    if task.state == RotationState.PENDING:

        if rows:

            raise LifecycleTransactionError(
                "Pending rotation contains unresolved "
                "recovery information."
            )

        return None

    if task.state not in RECOVERY_STATES:

        raise LifecycleTransactionError(
            "Unsupported protected lifecycle state."
        )

    if len(rows) != 1:

        raise LifecycleTransactionError(
            "Expected exactly one encrypted recovery record."
        )

    row = rows[0]

    if (
        row[0] != task.id
        or row[1] != task.account_id
    ):

        raise LifecycleTransactionError(
            "Recovery record identity mismatch."
        )

    decrypt_recovery(
        key,
        task.id,
        task.account_id,
        row[2],
    )

    return row[2]


def require_credential_ciphertext(
    connection,
    account_id,
):

    row = connection.execute(
        """
        SELECT encrypted_data
        FROM credentials
        WHERE id = ?
        """,
        (account_id,),
    ).fetchone()

    if (
        row is None
        or not isinstance(row[0], bytes)
    ):

        raise LifecycleTransactionError(
            "Original credential is unavailable."
        )

    return row[0]


@contextmanager
def lifecycle_transaction(
    journal,
    repository,
    versions,
    lease,
    task_id,
    *,
    target_state,
):

    if not isinstance(
        target_state,
        RotationState,
    ):

        raise LifecycleTransactionError(
            "Invalid target rotation state."
        )

    claims = ExecutionClaimStore(
        journal,
        repository,
        versions,
    )

    try:

        with protected_execution(
            journal,
            repository,
            versions,
            lease,
            task_id,
        ) as connection:

            key = journal._require_key()

            original_task = claims._require_task(
                connection,
                task_id,
            )

            operation = LIFECYCLE_OPERATIONS.get(
                (
                    original_task.state,
                    target_state,
                )
            )

            if operation is None:

                raise LifecycleTransactionError(
                    "Protected lifecycle transition is not permitted."
                )

            require_stored_account_allowed(
                connection,
                key,
                original_task.account_id,
                operation,
            )

            versions.require_current(
                connection,
                original_task.id,
                original_task.account_id,
            )

            require_no_pending_intervention(
                connection,
                key,
                original_task.id,
                original_task.account_id,
            )

            original_claim = require_claim_ciphertext(
                connection
            )

            original_credential = (
                require_credential_ciphertext(
                    connection,
                    original_task.account_id,
                )
            )

            original_recovery = validate_recovery_state(
                connection,
                key,
                original_task,
            )

            # Lifecycle mutations occur inside
            # this protected transaction.

            yield connection

            if not connection.in_transaction:

                raise LifecycleTransactionError(
                    "Protected transaction ended unexpectedly."
                )

            current_task = claims._require_task(
                connection,
                task_id,
            )

            if (
                current_task.id != original_task.id
                or current_task.account_id
                != original_task.account_id
                or current_task.created_at
                != original_task.created_at
                or current_task.risk_score
                != original_task.risk_score
                or current_task.updated_at
                < original_task.updated_at
                or current_task.state != target_state
            ):

                raise LifecycleTransactionError(
                    "Final lifecycle state validation failed."
                )

            if (
                require_claim_ciphertext(connection)
                != original_claim
            ):

                raise LifecycleTransactionError(
                    "Persistent execution claim was modified."
                )

            current_credential = (
                require_credential_ciphertext(
                    connection,
                    current_task.account_id,
                )
            )

            if current_credential != original_credential:

                raise LifecycleTransactionError(
                    "Original credential changed unexpectedly."
                )

            versions.require_current(
                connection,
                current_task.id,
                current_task.account_id,
            )

            require_no_pending_intervention(
                connection,
                key,
                current_task.id,
                current_task.account_id,
            )

            require_stored_account_allowed(
                connection,
                key,
                current_task.account_id,
                operation,
            )

            current_recovery = validate_recovery_state(
                connection,
                key,
                current_task,
            )

            if (
                original_recovery is not None
                and current_recovery != original_recovery
            ):

                raise LifecycleTransactionError(
                    "Encrypted recovery information was modified."
                )

    except LifecycleTransactionError:

        raise

    except Exception:

        raise LifecycleTransactionError(
            "Protected lifecycle validation failed. "
            "Recovery information has been preserved."
        ) from None
