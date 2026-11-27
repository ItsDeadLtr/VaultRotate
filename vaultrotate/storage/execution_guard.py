from contextlib import contextmanager

from vaultrotate.storage.execution_claim import (
    ExecutionClaimStore,
    ExecutionClaimError,
)

from vaultrotate.storage.execution_transaction import (
    execution_transaction,
    ExecutionTransactionError,
)


class ExecutionGuardError(RuntimeError):
    pass


@contextmanager
def protected_execution(
    journal,
    repository,
    versions,
    lease,
    task_id,
):

    claims = ExecutionClaimStore(
        journal,
        repository,
        versions,
    )

    try:

        with execution_transaction(
            journal,
            lease,
        ) as connection:

            row = connection.execute(
                """
                SELECT account_id
                FROM rotation_tasks
                WHERE id = ?
                """,
                (task_id,),
            ).fetchone()

            if row is None:

                raise ExecutionGuardError(
                    "Associated rotation task is missing."
                )

            account_id = row[0]

            original_claim = claims.require_current(
                connection,
                lease,
                task_id,
                account_id,
            )

            yield connection

            if not connection.in_transaction:

                raise ExecutionGuardError(
                    "Protected transaction ended unexpectedly."
                )

            current_claim = claims.require_current(
                connection,
                lease,
                task_id,
                account_id,
            )

            if current_claim != original_claim:

                raise ExecutionGuardError(
                    "Execution claim changed during operation."
                )

    except (
        ExecutionClaimError,
        ExecutionTransactionError,
    ):

        raise ExecutionGuardError(
            "Protected execution ownership "
            "could not be validated."
        ) from None
