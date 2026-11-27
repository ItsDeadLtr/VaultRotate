from vaultrotate.storage.execution_transaction import (
    execution_transaction,
    ExecutionTransactionError,
)

from vaultrotate.storage.account_policy_guard import (
    require_stored_account_allowed,
    AccountPolicyGuardError,
    AccountAutomationDeniedError,
)

from vaultrotate.security.account_access_policy import (
    AccountOperation,
)


class ExecutionAccountGuardError(RuntimeError):
    pass


class RestrictedAccountExecutionError(
    ExecutionAccountGuardError
):

    def __init__(self, decision):

        self.decision = decision

        super().__init__(
            decision.reason.value
        )


def require_execution_account_allowed(
    journal,
    lease,
    task_id,
    operation,
):

    if (
        not isinstance(task_id, str)
        or not task_id.strip()
        or len(task_id) > 256
    ):

        raise ExecutionAccountGuardError(
            "Invalid rotation task identifier."
        )

    if not isinstance(operation, AccountOperation):

        raise ExecutionAccountGuardError(
            "Invalid account operation."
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

                raise ExecutionAccountGuardError(
                    "Associated rotation task is missing."
                )

            return require_stored_account_allowed(
                connection,
                journal._require_key(),
                row[0],
                operation,
            )

    except AccountAutomationDeniedError as error:

        raise RestrictedAccountExecutionError(
            error.decision
        ) from None

    except (
        AccountPolicyGuardError,
        ExecutionTransactionError,
    ):

        raise ExecutionAccountGuardError(
            "Execution account authorization failed."
        ) from None
