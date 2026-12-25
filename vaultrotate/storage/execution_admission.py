from vaultrotate.security.recovery_crypto import (
    decrypt_recovery,
)

from vaultrotate.storage.execution_claim import (
    ExecutionClaimStore,
    ExecutionClaimError,
    ExecutionClaimConflictError,
)

from vaultrotate.storage.execution_transaction import (
    execution_transaction,
)

from vaultrotate.storage.account_policy_guard import (
    require_stored_account_allowed,
)

from vaultrotate.storage.intervention_guard import (
    require_no_pending_intervention,
)

from vaultrotate.security.account_access_policy import (
    AccountOperation,
)

from vaultrotate.core.rotation import RotationState


class ExecutionAdmissionError(RuntimeError):
    pass


class ExecutionAdmissionController:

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

        self._versions = versions

        self._vault = journal._vault

    def require_idle(self, lease):

        try:

            self._claims.initialize(lease)

            with execution_transaction(
                self._journal,
                lease,
            ) as connection:

                existing = self._claims._read_claim(
                    connection
                )

                if existing is not None:

                    raise ExecutionAdmissionError(
                        "An unresolved execution claim exists. "
                        "Manual reconciliation is required."
                    )

        except ExecutionAdmissionError:

            raise

        except Exception:

            raise ExecutionAdmissionError(
                "Execution claim storage could not be validated."
            ) from None

    def admit(self, lease, task_id):

        # Admission always creates a new persistent
        # claim. It never adopts an existing claim.

        try:

            self._claims.initialize(lease)

            return self._claims.acquire(
                lease,
                task_id,
            )

        except ExecutionClaimConflictError:

            raise ExecutionAdmissionError(
                "An unresolved execution claim exists. "
                "Manual reconciliation is required."
            ) from None

        except Exception:

            raise ExecutionAdmissionError(
                "Persistent execution admission failed."
            ) from None

    def require_current(
        self,
        lease,
        task_id,
        operation,
        *,
        expected_states,
    ):

        if not isinstance(
            operation,
            AccountOperation,
        ):

            raise ExecutionAdmissionError(
                "Invalid execution operation."
            )

        if (
            type(expected_states) is not frozenset
            or not expected_states
            or any(
                not isinstance(state, RotationState)
                for state in expected_states
            )
        ):

            raise ExecutionAdmissionError(
                "Invalid expected execution states."
            )

        try:

            with execution_transaction(
                self._journal,
                lease,
            ) as connection:

                task = self._claims._require_task(
                    connection,
                    task_id,
                )

                claim = self._claims.require_current(
                    connection,
                    lease,
                    task.id,
                    task.account_id,
                )

                if task.state not in expected_states:

                    raise ExecutionAdmissionError(
                        "Unexpected rotation lifecycle state."
                    )

                key = self._journal._require_key()

                require_stored_account_allowed(
                    connection,
                    key,
                    task.account_id,
                    operation,
                )

                self._versions.require_current(
                    connection,
                    task.id,
                    task.account_id,
                )

                require_no_pending_intervention(
                    connection,
                    key,
                    task.id,
                    task.account_id,
                )


                if task.state == RotationState.PENDING:

                    unexpected_recovery = connection.execute(
                        """
                        SELECT 1
                        FROM recovery_journal
                        WHERE task_id = ?
                           OR account_id = ?
                        """,
                        (
                            task.id,
                            task.account_id,
                        ),
                    ).fetchone()

                    if unexpected_recovery is not None:

                        raise ExecutionAdmissionError(
                            "Pending rotation contains unresolved "
                            "recovery information."
                        )

                if task.state in {
                    RotationState.GENERATED,
                    RotationState.RECOVERY_REQUIRED,
                    RotationState.CHANGED,
                    RotationState.VERIFIED,
                }:

                    recovery_rows = connection.execute(
                        '''
                        SELECT task_id, account_id,
                               encrypted_data
                        FROM recovery_journal
                        WHERE task_id = ?
                           OR account_id = ?
                        ''',
                        (
                            task.id,
                            task.account_id,
                        ),
                    ).fetchall()

                    if len(recovery_rows) != 1:

                        raise ExecutionAdmissionError(
                            "Authenticated recovery information "
                            "is required."
                        )

                    recovery = recovery_rows[0]

                    if (
                        recovery[0] != task.id
                        or recovery[1] != task.account_id
                    ):

                        raise ExecutionAdmissionError(
                            "Recovery record identity mismatch."
                        )

                    decrypt_recovery(
                        key,
                        task.id,
                        task.account_id,
                        recovery[2],
                    )

                return claim

        except ExecutionAdmissionError:

            raise

        except Exception:

            raise ExecutionAdmissionError(
                "Execution ownership, account policy or "
                "credential integrity validation failed."
            ) from None

    def require_authentication_owner(
        self,
        lease,
        task_id,
    ):

        return self.require_current(
            lease,
            task_id,
            AccountOperation.AUTHENTICATE,
            expected_states=frozenset({
                RotationState.PENDING,
            }),
        )

    def require_generation_owner(
        self,
        lease,
        task_id,
    ):

        return self.require_current(
            lease,
            task_id,
            AccountOperation.CHANGE_PASSWORD,
            expected_states=frozenset({
                RotationState.PENDING,
            }),
        )

    def require_submission_owner(
        self,
        lease,
        task_id,
    ):

        return self.require_current(
            lease,
            task_id,
            AccountOperation.CHANGE_PASSWORD,
            expected_states=frozenset({
                RotationState.RECOVERY_REQUIRED,
            }),
        )

    def require_verification_owner(
        self,
        lease,
        task_id,
    ):

        return self.require_current(
            lease,
            task_id,
            AccountOperation.VERIFY_PASSWORD,
            expected_states=frozenset({
                RotationState.CHANGED,
            }),
        )
