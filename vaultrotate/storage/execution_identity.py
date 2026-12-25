import secrets

from vaultrotate.storage.execution_claim import (
    ExecutionClaimStore,
)

from vaultrotate.storage.execution_transaction import (
    execution_transaction,
    require_execution_owner,
)

from vaultrotate.storage.rotation_lock import (
    RotationExecutionLease,
)

from vaultrotate.storage.claim_history_integrity import (
    require_claim_not_resolved,
    inspect_claim_history_integrity,
)

from vaultrotate.storage.manual_recovery_history_integrity import (
    inspect_manual_history_integrity,
)


class ExecutionIdentityError(RuntimeError):
    pass


class ExecutionIdentityController:

    def __init__(
        self,
        journal,
        repository,
        versions,
    ):

        self._claims = ExecutionClaimStore(
            journal,
            repository,
            versions,
        )

        self._journal = journal

        self._repository = repository

        self._vault = journal._vault

    def renew(self, lease):

        if type(lease) is not RotationExecutionLease:

            raise ExecutionIdentityError(
                "Valid execution lease required."
            )

        try:

            with self._vault._session_lock:

                require_execution_owner(
                    self._journal,
                    lease,
                )

                original_id = lease.execution_id

                self._claims.initialize(lease)

                with execution_transaction(
                    self._journal,
                    lease,
                ) as connection:

                    existing = self._claims._read_claim(
                        connection
                    )

                    if existing is not None:

                        raise ExecutionIdentityError(
                            "Cannot renew execution identity "
                            "while an unresolved claim exists."
                        )

                    recovery = connection.execute(
                        """
                        SELECT 1
                        FROM recovery_journal
                        LIMIT 1
                        """
                    ).fetchone()

                    if recovery is not None:

                        raise ExecutionIdentityError(
                            "Cannot renew execution identity "
                            "while recovery information exists."
                        )

                    key = self._journal._require_key()

                    rows = connection.execute(
                        """
                        SELECT id, account_id, risk_score,
                               state, created_at, updated_at
                        FROM rotation_tasks
                        """
                    ).fetchall()

                    tasks = {
                        row[0]: self._repository._deserialize(row)
                        for row in rows
                    }

                    claim_history = inspect_claim_history_integrity(
                        connection,
                        key,
                        tasks,
                    )

                    manual_history = inspect_manual_history_integrity(
                        connection,
                        key,
                        tasks,
                    )

                    if (
                        not claim_history.valid
                        or not manual_history.valid
                    ):

                        raise ExecutionIdentityError(
                            "Execution history is inconsistent."
                        )

                    candidate = secrets.token_hex(32)

                    if candidate == original_id:

                        raise ExecutionIdentityError(
                            "Execution identity collision detected."
                        )

                    require_claim_not_resolved(
                        connection,
                        key,
                        candidate,
                    )

                require_execution_owner(
                    self._journal,
                    lease,
                )

                if lease.execution_id != original_id:

                    raise ExecutionIdentityError(
                        "Execution identity changed unexpectedly."
                    )

                # Renew the task execution identity
                # without releasing the existing OS lock.

                lease._execution_id = candidate

                return candidate

        except ExecutionIdentityError:

            raise

        except Exception:

            raise ExecutionIdentityError(
                "Execution identity renewal failed."
            ) from None
