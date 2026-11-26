from vaultrotate.core.rotation_queue import RotationQueue

from vaultrotate.core.rotation import (
    RotationState,
)

from vaultrotate.storage.recovery_journal import (
    RecoveryJournalError,
)


class RotationLifecycleError(RuntimeError):
    pass


class RotationLifecycle:

    def __init__(self, queue, journal):
        if not isinstance(queue, RotationQueue):

            raise RotationLifecycleError(
                "Legacy controllers require an in-memory queue."
            )

        self._queue = queue
        self._journal = journal

    def _require_task(self, task_id):
        task = self._queue.get(task_id)

        if task is None:
            raise RotationLifecycleError(
                "Rotation task not found."
            )

        return task

    def _require_state(self, task, *states):
        if task.state not in states:
            raise RotationLifecycleError(
                "Operation is not permitted in "
                "the current rotation state."
            )

    def _require_recovery(self, task):
        record = self._journal.get(task.id)

        if record is None:
            raise RotationLifecycleError(
                "Encrypted recovery record is missing."
            )

        if record.account_id != task.account_id:
            raise RotationLifecycleError(
                "Recovery account identity mismatch."
            )

        return record

    def stage_replacement(
        self,
        task_id,
        replacement_password,
    ):
        task = self._require_task(task_id)

        self._require_state(
            task,
            RotationState.PENDING,
        )

        try:
            self._journal.stage(
                task.id,
                task.account_id,
                replacement_password,
            )

        except RecoveryJournalError:
            raise RotationLifecycleError(
                "Unable to stage replacement password."
            ) from None

        # Advance only after the database commit succeeds.
        return self._queue.advance(
            task.id,
            RotationState.GENERATED,
        )

    def prepare_website_change(self, task_id):
        task = self._require_task(task_id)

        self._require_state(
            task,
            RotationState.GENERATED,
        )

        record = self._require_recovery(task)

        # Enter recovery state BEFORE releasing the password
        # for use on an external website.
        self._queue.fail(
            task.id,
            website_change_uncertain=True,
        )

        return record.replacement_password

    def confirm_website_changed(self, task_id):
        task = self._require_task(task_id)

        self._require_state(
            task,
            RotationState.RECOVERY_REQUIRED,
        )

        self._require_recovery(task)

        return self._queue.advance(
            task.id,
            RotationState.CHANGED,
        )

    def confirm_password_verified(self, task_id):
        task = self._require_task(task_id)

        self._require_state(
            task,
            RotationState.CHANGED,
            RotationState.RECOVERY_REQUIRED,
        )

        self._require_recovery(task)

        return self._queue.advance(
            task.id,
            RotationState.VERIFIED,
        )

    def record_failure(self, task_id):
        task = self._require_task(task_id)

        if task.state == RotationState.RECOVERY_REQUIRED:
            return task

        if self._journal.has_pending_recovery(
            task.account_id
        ):
            self._require_state(
                task,
                RotationState.GENERATED,
                RotationState.CHANGED,
                RotationState.VERIFIED,
            )

            return self._queue.fail(
                task.id,
                website_change_uncertain=True,
            )

        return self._queue.fail(task.id)

    def cancel(self, task_id):
        task = self._require_task(task_id)

        if self._journal.has_pending_recovery(
            task.account_id
        ):
            raise RotationLifecycleError(
                "A staged replacement exists. "
                "Recovery reconciliation is required."
            )

        self._require_state(
            task,
            RotationState.PENDING,
        )

        return self._queue.cancel(task.id)

    def recover_replacement(self, task_id):
        task = self._require_task(task_id)

        self._require_state(
            task,
            RotationState.RECOVERY_REQUIRED,
            RotationState.CHANGED,
            RotationState.VERIFIED,
        )

        record = self._require_recovery(task)

        return record.replacement_password
