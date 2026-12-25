from dataclasses import dataclass

from vaultrotate.core.rotation import (
    RotationState,
    create_rotation_task,
    transition,
    cancel_rotation,
    fail_rotation,
)

from vaultrotate.security.remediation import (
    RemediationAction,
    build_remediation_plan,
)


class RotationQueueError(ValueError):
    pass


@dataclass(frozen=True)
class QueueStatistics:
    total: int
    pending: int
    in_progress: int
    completed: int
    cancelled: int
    failed: int
    recovery_required: int
    deferred: int = 0

    manually_reconciled: int = 0


class RotationQueue:

    def __init__(self):
        self._tasks = {}

    def __len__(self):
        return len(self._tasks)

    def get(self, task_id):
        return self._tasks.get(task_id)

    def _require_task(self, task_id):
        task = self.get(task_id)

        if task is None:
            raise RotationQueueError(
                "Rotation task not found."
            )

        return task

    def active_for_account(self, account_id):
        for task in self._tasks.values():
            if (
                task.account_id == account_id
                and not task.is_terminal
            ):
                return task

        return None

    def add(self, account_id, risk_score):
        task = create_rotation_task(
            account_id,
            risk_score,
        )

        if self.active_for_account(account_id):
            raise RotationQueueError(
                "Account already has an active rotation task."
            )

        self._tasks[task.id] = task

        return task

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

            task = self.add(
                recommendation.account_id,
                recommendation.risk_score,
            )

            added.append(task)

        return tuple(added)

    def list_tasks(self):
        return tuple(
            sorted(
                self._tasks.values(),
                key=lambda task: (
                    -task.risk_score,
                    task.created_at,
                    task.id,
                ),
            )
        )

    def pending_tasks(self):
        return tuple(
            task
            for task in self.list_tasks()
            if task.state == RotationState.PENDING
        )

    def next_pending(self):
        pending = self.pending_tasks()

        return pending[0] if pending else None

    def advance(self, task_id, target):
        task = self._require_task(task_id)

        updated = transition(task, target)

        self._tasks[task_id] = updated

        return updated

    def cancel(self, task_id):
        task = self._require_task(task_id)

        updated = cancel_rotation(task)

        self._tasks[task_id] = updated

        return updated

    def fail(
        self,
        task_id,
        *,
        website_change_uncertain=False,
    ):
        task = self._require_task(task_id)

        updated = fail_rotation(
            task,
            website_change_uncertain=(
                website_change_uncertain
            ),
        )

        self._tasks[task_id] = updated

        return updated

    def remove(self, task_id):
        task = self._require_task(task_id)

        if not task.is_terminal:
            raise RotationQueueError(
                "Active rotation tasks cannot be removed."
            )

        del self._tasks[task_id]

    def clear_terminal(self):
        removable = [
            task.id
            for task in self._tasks.values()
            if task.is_terminal
        ]

        for task_id in removable:
            del self._tasks[task_id]

        return len(removable)

    def statistics(self):
        states = [
            task.state
            for task in self._tasks.values()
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
