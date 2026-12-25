from vaultrotate.storage.rotation_repository import (
    RotationAdmissionError,
)

from vaultrotate.core.rotation import (
    RotationState,
    create_rotation_task,
    transition,
    cancel_rotation,
    fail_rotation,
)

from vaultrotate.core.rotation_queue import (
    QueueStatistics,
    RotationQueueError,
)

from vaultrotate.security.remediation import (
    RemediationAction,
    build_remediation_plan,
)


class PersistentRotationQueue:

    def __init__(self, repository):
        self._repository = repository

    def __len__(self):
        return self._repository.count()

    def get(self, task_id):
        return self._repository.get(task_id)

    def _require_task(self, task_id):
        task = self.get(task_id)

        if task is None:
            raise RotationQueueError(
                "Rotation task not found."
            )

        return task

    def active_for_account(self, account_id):
        return self._repository.active_for_account(
            account_id
        )

    def add(self, account_id, risk_score):
        if self.active_for_account(account_id):
            raise RotationQueueError(
                "Account already has an active rotation task."
            )

        task = create_rotation_task(
            account_id,
            risk_score,
        )

        return self._repository.add(task)

    def populate_from_report(self, report):

        added = []

        plan = build_remediation_plan(
            report.accounts
        )

        for recommendation in plan:

            if (
                recommendation.action
                != RemediationAction.ROTATE
            ):
                continue

            if self.active_for_account(
                recommendation.account_id
            ):
                continue

            try:

                task = self.add(
                    recommendation.account_id,
                    recommendation.risk_score,
                )

            except RotationAdmissionError:

                # Policy-denied accounts remain
                # available for manual rotation.

                continue

            added.append(task)

        return tuple(added)

    def list_tasks(self):
        return self._repository.list_tasks()

    def pending_tasks(self):

        return self._repository.pending_tasks()

    def blocked_pending_tasks(self):

        return self._repository.blocked_pending_tasks()

    def next_pending(self):
        pending = self.pending_tasks()

        return pending[0] if pending else None

    def advance(self, task_id, target):
        previous = self._require_task(task_id)
        if previous.state == RotationState.DEFERRED or target == RotationState.DEFERRED:
            raise RotationQueueError("Use the authentication intervention controller for deferred rotations.")

        updated = transition(
            previous,
            target,
        )

        return self._repository.update(
            previous,
            updated,
        )

    def cancel(self, task_id):
        previous = self._require_task(task_id)
        if previous.state == RotationState.DEFERRED:
            raise RotationQueueError("Deferred rotation requires intervention resolution.")

        updated = cancel_rotation(previous)

        return self._repository.update(
            previous,
            updated,
        )

    def fail(
        self,
        task_id,
        *,
        website_change_uncertain=False,
    ):
        previous = self._require_task(task_id)

        updated = fail_rotation(
            previous,
            website_change_uncertain=(
                website_change_uncertain
            ),
        )

        return self._repository.update(
            previous,
            updated,
        )

    def statistics(self):
        states = [
            task.state
            for task in self.list_tasks()
        ]

        in_progress = {
            RotationState.GENERATED,
            RotationState.CHANGED,
            RotationState.VERIFIED,
            RotationState.SAVED,
        }

        return QueueStatistics(
            total=len(states),
            deferred=states.count(RotationState.DEFERRED),
            pending=states.count(
                RotationState.PENDING
            ),
            in_progress=sum(
                state in in_progress
                for state in states
            ),
            manually_reconciled=states.count(RotationState.MANUALLY_RECONCILED),
            completed=states.count(
                RotationState.COMPLETED
            ),
            cancelled=states.count(
                RotationState.CANCELLED
            ),
            failed=states.count(
                RotationState.FAILED
            ),
            recovery_required=states.count(
                RotationState.RECOVERY_REQUIRED
            ),
        )
