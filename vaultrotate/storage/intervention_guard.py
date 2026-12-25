from vaultrotate.storage.intervention_repository import (
    decrypt_intervention,
    InterventionRepositoryError,
)


class InterventionGuardError(RuntimeError):
    pass


def require_no_pending_intervention(
    connection,
    vault_key,
    task_id,
    account_id,
):

    if not connection.in_transaction:

        raise InterventionGuardError(
            "Intervention checks require an active transaction."
        )

    exists = connection.execute(
        """
        SELECT 1
        FROM sqlite_master
        WHERE type = 'table'
          AND name = 'authentication_interventions'
        """
    ).fetchone()

    # Support vaults created before authentication
    # intervention storage was introduced.

    if exists is None:
        return

    rows = connection.execute(
        """
        SELECT id, task_id, account_id, encrypted_data
        FROM authentication_interventions
        WHERE task_id = ?
           OR account_id = ?
        """,
        (
            task_id,
            account_id,
        ),
    ).fetchall()

    for row in rows:

        try:

            intervention = decrypt_intervention(
                vault_key,
                row[0],
                row[1],
                row[2],
                row[3],
            )

        except InterventionRepositoryError:

            raise InterventionGuardError(
                "Authentication intervention integrity "
                "could not be verified."
            ) from None

        if (
            intervention.task_id == task_id
            and intervention.account_id != account_id
        ):

            raise InterventionGuardError(
                "Authentication intervention "
                "account identity mismatch."
            )

        if intervention.is_pending:

            raise InterventionGuardError(
                "An unresolved authentication "
                "intervention exists."
            )
