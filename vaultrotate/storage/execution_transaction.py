from contextlib import contextmanager

from vaultrotate.storage.rotation_lock import (
    RotationExecutionLease,
    RotationLockError,
    canonical_database_path,
)


class ExecutionTransactionError(RuntimeError):
    pass


def require_execution_owner(journal, lease):

    if type(lease) is not RotationExecutionLease:

        raise ExecutionTransactionError(
            "Valid execution lease required."
        )

    try:

        journal_path = canonical_database_path(
            journal._path
        )

        vault_path = canonical_database_path(
            journal._vault.path
        )

        if journal_path != vault_path:

            raise ExecutionTransactionError(
                "Journal and vault database mismatch."
            )

        lease.require_owner(
            journal_path,
            vault=journal._vault,
        )

    except RotationLockError:

        raise ExecutionTransactionError(
            "Execution ownership validation failed."
        ) from None


@contextmanager
def execution_transaction(journal, lease):

    vault = journal._vault

    # Prevent another thread from invalidating
    # the vault session during the transaction.

    with vault._session_lock:

        require_execution_owner(
            journal,
            lease,
        )

        with journal._connection() as connection:

            connection.execute("BEGIN IMMEDIATE")

            require_execution_owner(
                journal,
                lease,
            )

            yield connection

            # The caller must not commit or roll back
            # the transaction independently.

            if not connection.in_transaction:

                raise ExecutionTransactionError(
                    "Protected transaction ended unexpectedly."
                )

            # Validate ownership immediately before
            # the journal commits the transaction.

            require_execution_owner(
                journal,
                lease,
            )
