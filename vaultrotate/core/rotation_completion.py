from vaultrotate.core.rotation_queue import RotationQueue

from vaultrotate.core.rotation import (
    RotationState,
)


class RotationCompletionError(RuntimeError):
    pass


class RotationCompletion:

    def __init__(self, queue, journal, committer):
        if not isinstance(queue, RotationQueue):

            raise RotationCompletionError(
                "Legacy controllers require an in-memory queue."
            )

        self._queue = queue
        self._journal = journal
        self._committer = committer

    def _require_task(self, task_id):
        task = self._queue.get(task_id)

        if task is None:
            raise RotationCompletionError(
                "Rotation task not found."
            )

        return task

    def finalize(self, task_id):
        task = self._require_task(task_id)

        if task.state == RotationState.COMPLETED:
            return task

        if task.state == RotationState.SAVED:
            return self.complete_saved(task.id)

        if task.state != RotationState.VERIFIED:
            raise RotationCompletionError(
                "Replacement password must be verified "
                "before finalization."
            )

        record = self._journal.get(task.id)

        if record is None:
            raise RotationCompletionError(
                "Recovery record is missing. "
                "Manual reconciliation is required."
            )

        if record.account_id != task.account_id:
            raise RotationCompletionError(
                "Recovery account identity mismatch."
            )

        del record

        try:
            account_id = self._committer.commit(task)

        except Exception:
            raise RotationCompletionError(
                "Unable to finalize rotation. "
                "Reconcile the recovery record "
                "before attempting another change."
            ) from None

        if account_id != task.account_id:
            raise RotationCompletionError(
                "Committed account identity mismatch."
            )

        saved = self._queue.advance(
            task.id,
            RotationState.SAVED,
        )

        return self.complete_saved(saved.id)

    def complete_saved(self, task_id):
        task = self._require_task(task_id)

        if task.state == RotationState.COMPLETED:
            return task

        if task.state != RotationState.SAVED:
            raise RotationCompletionError(
                "Credential has not been marked as saved."
            )

        if self._journal.has_pending_recovery(
            task.account_id
        ):
            raise RotationCompletionError(
                "Unresolved recovery data remains."
            )

        return self._queue.advance(
            task.id,
            RotationState.COMPLETED,
        )

    def can_finalize(self, task_id):
        task = self._require_task(task_id)

        if task.state != RotationState.VERIFIED:
            return False

        record = self._journal.get(task.id)

        return (
            record is not None
            and record.account_id == task.account_id
        )
