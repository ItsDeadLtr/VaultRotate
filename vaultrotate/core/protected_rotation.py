from contextlib import contextmanager

from vaultrotate.storage.lifecycle_transaction import (
    lifecycle_transaction,
    LifecycleTransactionError,
)

from vaultrotate.storage.account_policy_guard import (
    require_stored_account_allowed,
    AccountPolicyGuardError,
)

from vaultrotate.security.account_access_policy import (
    AccountOperation,
)

from vaultrotate.storage.intervention_guard import (
    require_no_pending_intervention,
    InterventionGuardError,
)

from datetime import datetime, timezone

from vaultrotate.core.rotation import (
    RotationState,
    transition,
)

from vaultrotate.security.recovery_crypto import (
    encrypt_recovery,
    decrypt_recovery,
)


class ProtectedRotationError(RuntimeError):
    pass


class ProtectedRotation:

    def __init__(self, journal, repository, versions):

        if (
            repository._journal is not journal
            or versions._journal is not journal
            or versions._repository is not repository
        ):
            raise ProtectedRotationError(
                "Vault session mismatch."
            )

        self._journal = journal
        self._repository = repository
        self._versions = versions


    @contextmanager
    def _lifecycle_transaction(
        self,
        lease,
        task_id,
        target_state,
    ):

        try:

            with lifecycle_transaction(
                self._journal,
                self._repository,
                self._versions,
                lease,
                task_id,
                target_state=target_state,
            ) as connection:

                yield connection

        except LifecycleTransactionError as error:

            raise ProtectedRotationError(
                str(error)
            ) from None


    def _require_task(self, connection, task_id):

        row = connection.execute(
            """
            SELECT id, account_id, risk_score,
                   state, created_at, updated_at
            FROM rotation_tasks
            WHERE id = ?
            """,
            (task_id,),
        ).fetchone()

        task = self._repository._deserialize(row)

        if task is None:
            raise ProtectedRotationError(
                "Rotation task not found."
            )

        return task

    def _require_state(self, task, *states):

        if task.state not in states:
            raise ProtectedRotationError(
                "Operation is not permitted "
                "in the current rotation state."
            )

    def _advance(self, connection, task, target):

        updated = transition(task, target)

        result = connection.execute(
            """
            UPDATE rotation_tasks
            SET state = ?, updated_at = ?
            WHERE id = ?
              AND account_id = ?
              AND state = ?
              AND updated_at = ?
            """,
            (
                updated.state.value,
                updated.updated_at.isoformat(),
                task.id,
                task.account_id,
                task.state.value,
                task.updated_at.isoformat(),
            ),
        )

        if result.rowcount != 1:
            raise ProtectedRotationError(
                "Rotation state changed unexpectedly."
            )

        return updated

    def _require_recovery(self, connection, task):

        row = connection.execute(
            """
            SELECT account_id, encrypted_data
            FROM recovery_journal
            WHERE task_id = ?
            """,
            (task.id,),
        ).fetchone()

        if row is None:
            raise ProtectedRotationError(
                "Encrypted recovery record missing."
            )

        if row[0] != task.account_id:
            raise ProtectedRotationError(
                "Recovery account identity mismatch."
            )

        return decrypt_recovery(
            self._journal._require_key(),
            task.id,
            task.account_id,
            row[1],
        )

    def stage_replacement(
        self,
        task_id,
        replacement_password,
        *,
        lease,
    ):

        with self._lifecycle_transaction(
            lease,
            task_id,
            RotationState.GENERATED,
        ) as connection:

            task = self._require_task(
                connection,
                task_id,
            )

            self._require_state(
                task,
                RotationState.PENDING,
            )

            try:

                require_no_pending_intervention(
                    connection,
                    self._journal._require_key(),
                    task.id,
                    task.account_id,
                )

            except InterventionGuardError as error:

                raise ProtectedRotationError(
                    str(error)
                ) from None

            self._versions.require_current(
                connection,
                task.id,
                task.account_id,
            )

            existing = connection.execute(
                """
                SELECT 1 FROM recovery_journal
                WHERE task_id = ? OR account_id = ?
                """,
                (task.id, task.account_id),
            ).fetchone()

            if existing is not None:
                raise ProtectedRotationError(
                    "Unresolved recovery record exists."
                )

            try:
                require_stored_account_allowed(
                    connection,
                    self._journal._require_key(),
                    task.account_id,
                    AccountOperation.CHANGE_PASSWORD,
                )

            except AccountPolicyGuardError:
                raise ProtectedRotationError(
                    "Account automation is not authorized. "
                    "Existing recovery information is preserved."
                ) from None

            encrypted_data = encrypt_recovery(
                self._journal._require_key(),
                task.id,
                task.account_id,
                replacement_password,
            )

            connection.execute(
                """
                INSERT INTO recovery_journal (
                    task_id,
                    account_id,
                    encrypted_data,
                    created_at
                )
                VALUES (?, ?, ?, ?)
                """,
                (
                    task.id,
                    task.account_id,
                    encrypted_data,
                    datetime.now(
                        timezone.utc
                    ).isoformat(),
                ),
            )

            updated = self._advance(
                connection,
                task,
                RotationState.GENERATED,
            )

        return updated

    def prepare_website_change(self, task_id, *, lease):

        with self._lifecycle_transaction(
            lease,
            task_id,
            RotationState.RECOVERY_REQUIRED,
        ) as connection:

            task = self._require_task(
                connection,
                task_id,
            )

            self._require_state(
                task,
                RotationState.GENERATED,
            )

            try:

                require_no_pending_intervention(
                    connection,
                    self._journal._require_key(),
                    task.id,
                    task.account_id,
                )

            except InterventionGuardError as error:

                raise ProtectedRotationError(
                    str(error)
                ) from None

            self._versions.require_current(
                connection,
                task.id,
                task.account_id,
            )

            record = self._require_recovery(
                connection,
                task,
            )

            try:
                require_stored_account_allowed(
                    connection,
                    self._journal._require_key(),
                    task.account_id,
                    AccountOperation.CHANGE_PASSWORD,
                )

            except AccountPolicyGuardError:
                raise ProtectedRotationError(
                    "Account automation is not authorized. "
                    "Existing recovery information is preserved."
                ) from None

            self._advance(
                connection,
                task,
                RotationState.RECOVERY_REQUIRED,
            )

        # Release the replacement only after the
        # precautionary recovery state is committed.
        return record.replacement_password

    def confirm_website_changed(self, task_id, *, lease):

        with self._lifecycle_transaction(
            lease,
            task_id,
            RotationState.CHANGED,
        ) as connection:

            task = self._require_task(
                connection,
                task_id,
            )

            self._require_state(
                task,
                RotationState.RECOVERY_REQUIRED,
            )

            self._versions.require_current(
                connection,
                task.id,
                task.account_id,
            )

            self._require_recovery(connection, task)

            try:
                require_stored_account_allowed(
                    connection,
                    self._journal._require_key(),
                    task.account_id,
                    AccountOperation.CHANGE_PASSWORD,
                )

            except AccountPolicyGuardError:
                raise ProtectedRotationError(
                    "Account automation is not authorized. "
                    "Existing recovery information is preserved."
                ) from None

            updated = self._advance(
                connection,
                task,
                RotationState.CHANGED,
            )

        return updated

    def confirm_password_verified(self, task_id, *, lease):

        with self._lifecycle_transaction(
            lease,
            task_id,
            RotationState.VERIFIED,
        ) as connection:

            task = self._require_task(
                connection,
                task_id,
            )

            self._require_state(
                task,
                RotationState.CHANGED,
                RotationState.RECOVERY_REQUIRED,
            )

            self._versions.require_current(
                connection,
                task.id,
                task.account_id,
            )

            self._require_recovery(connection, task)

            try:
                require_stored_account_allowed(
                    connection,
                    self._journal._require_key(),
                    task.account_id,
                    AccountOperation.VERIFY_PASSWORD,
                )

            except AccountPolicyGuardError:
                raise ProtectedRotationError(
                    "Account automation is not authorized. "
                    "Existing recovery information is preserved."
                ) from None

            updated = self._advance(
                connection,
                task,
                RotationState.VERIFIED,
            )

        return updated
