from vaultrotate.storage.credential_guard import (
    table_exists,
)


class CancellationGuardError(RuntimeError):
    pass


def require_no_execution_claim(connection):

    if not connection.in_transaction:

        raise CancellationGuardError(
            "Cancellation checks require an active transaction."
        )

    if not table_exists(
        connection,
        "execution_claims",
    ):

        return

    row = connection.execute(
        """
        SELECT 1
        FROM execution_claims
        LIMIT 1
        """
    ).fetchone()

    if row is not None:

        raise CancellationGuardError(
            "An unresolved execution claim exists. "
            "Manual reconciliation is required."
        )
