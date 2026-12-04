from vaultrotate.storage.execution_admission import (
    ExecutionAdmissionController,
)

from vaultrotate.storage.execution_identity import (
    ExecutionIdentityController,
)

from vaultrotate.storage.execution_account_guard import (
    require_execution_account_allowed,
)

from vaultrotate.security.account_access_policy import (
    AccountOperation,
)

from vaultrotate.storage.rotation_lock import ownership_cancellation_callback

from vaultrotate.storage.rotation_lock import (
    rotation_execution_lock,
    RotationLockError,
)

from dataclasses import dataclass
from enum import Enum
from threading import Lock

from vaultrotate.core.rotation import RotationState

from vaultrotate.core.authentication_challenge import (
    RotationMode,
)

from vaultrotate.core.rotation_scheduler import (
    SchedulerStatus,
)

from vaultrotate.core.rotation_executor import (
    ExecutionStatus,
)


class BatchRotationError(RuntimeError):
    pass


class BatchStatus(str, Enum):

    COMPLETED = "Batch completed"
    LIMIT_REACHED = "Batch limit reached"
    CANCELLED = "Batch cancelled"
    USER_INTERVENTION = "User intervention required"
    RECOVERY_REQUIRED = "Recovery required"
    RATE_LIMITED = "Rate limited"
    SAFETY_STOP = "Safety stop"


@dataclass(frozen=True)
class BatchReport:

    status: BatchStatus
    attempted: int
    completed: int
    deferred: int

    scheduler_reports: tuple
    execution_reports: tuple

    @property
    def processed(self):

        return self.completed + self.deferred

    @property
    def requires_attention(self):

        return (
            self.deferred > 0
            or self.status in {
                BatchStatus.USER_INTERVENTION,
                BatchStatus.RECOVERY_REQUIRED,
                BatchStatus.RATE_LIMITED,
                BatchStatus.SAFETY_STOP,
            }
        )

    @property
    def completed_successfully(self):

        return self.status == BatchStatus.COMPLETED


class BatchRotationEngine:

    def __init__(
        self,
        scheduler,
        executor,
        versions,
    ):

        if (
            scheduler._queue is not executor._queue
            or executor._versions is not versions
            or versions._repository
            is not scheduler._queue._repository
        ):

            raise BatchRotationError(
                "Batch engine vault session mismatch."
            )

        self._scheduler = scheduler
        self._executor = executor
        self._versions = versions
        self._queue = scheduler._queue

        self._admission = ExecutionAdmissionController(
            versions._journal,
            versions._repository,
            versions,
        )

        self._identity = ExecutionIdentityController(
            versions._journal,
            versions._repository,
            versions,
        )


        self._run_lock = Lock()

    def run(
        self,
        *,
        mode=RotationMode.UNATTENDED,
        max_accounts=100,
        cancellation_callback=None,
    ):

        if not isinstance(mode, RotationMode):

            raise BatchRotationError(
                "Invalid rotation mode."
            )

        if (
            type(max_accounts) is not int
            or not 1 <= max_accounts <= 10000
        ):

            raise BatchRotationError(
                "Invalid batch account limit."
            )

        if (
            cancellation_callback is not None
            and not callable(cancellation_callback)
        ):

            raise BatchRotationError(
                "Invalid cancellation callback."
            )

        if not self._run_lock.acquire(
            blocking=False
        ):

            raise BatchRotationError(
                "Batch rotation is already running."
            )

        try:

            try:
                with rotation_execution_lock(self._versions._journal._path, vault=self._versions._journal._vault) as lease:
                    return self._run(
                        mode,
                        max_accounts,
                        ownership_cancellation_callback(lease, self._versions._journal._path, self._versions._journal._vault, cancellation_callback),
                        lease,
                    )

            except RotationLockError as error:
                raise BatchRotationError(str(error)) from None

        finally:

            self._run_lock.release()

    def _run(
        self,
        mode,
        max_accounts,
        cancellation_callback,
        lease,
    ):

        attempted = 0
        completed = 0
        deferred = 0

        scheduler_reports = []
        execution_reports = []

        def report(status):

            return BatchReport(
                status=status,
                attempted=attempted,
                completed=completed,
                deferred=deferred,
                scheduler_reports=tuple(
                    scheduler_reports
                ),
                execution_reports=tuple(
                    execution_reports
                ),
            )

        def cancelled():

            return (
                cancellation_callback is not None
                and cancellation_callback()
            )

        try:

            while attempted < max_accounts:

                if cancelled():

                    return report(
                        BatchStatus.CANCELLED
                    )

                reconciliation = (
                    self._scheduler
                    ._reconciler.inspect()
                )

                if reconciliation.requires_attention:

                    return report(
                        BatchStatus.RECOVERY_REQUIRED
                    )

                self._admission.require_idle(lease)

                task = self._queue.next_pending()

                if task is None:

                    return report(
                        BatchStatus.COMPLETED
                    )

                if task.state != RotationState.PENDING:

                    return report(
                        BatchStatus.SAFETY_STOP
                    )

                # Capture or validate the expected
                # credential before authentication.
                require_execution_account_allowed(
                    self._versions._journal,
                    lease,
                    task.id,
                    AccountOperation.AUTHENTICATE,
                )

                self._versions.bind(task.id)

                if cancelled():

                    return report(
                        BatchStatus.CANCELLED
                    )

                # Process one account at a time so
                # every account receives version binding.
                scheduled = self._scheduler.run(
                    mode=mode,
                    max_accounts=1,
                    cancellation_callback=(
                        cancellation_callback
                    ),
                    _lease=lease,
                )

                scheduler_reports.append(scheduled)

                attempted += scheduled.attempted
                deferred += scheduled.deferred

                if (
                    scheduled.status
                    == SchedulerStatus.READY_FOR_ROTATION
                ):

                    if (
                        scheduled.ready_task_id
                        != task.id
                    ):

                        return report(
                            BatchStatus.SAFETY_STOP
                        )

                    if cancelled():

                        return report(
                            BatchStatus.CANCELLED
                        )

                    executed = self._executor.execute(
                        task.id,
                        cancellation_callback=(
                            cancellation_callback
                        ),
                        _lease=lease,
                    )

                    execution_reports.append(
                        executed
                    )

                    if executed.completed:

                        completed += 1

                        self._admission.require_idle(
                            lease
                        )

                        self._identity.renew(lease)

                        continue

                    if executed.requires_recovery:

                        return report(
                            BatchStatus.RECOVERY_REQUIRED
                        )

                    if (
                        executed.status
                        == ExecutionStatus.CANCELLED
                    ):

                        return report(
                            BatchStatus.CANCELLED
                        )

                    return report(
                        BatchStatus.SAFETY_STOP
                    )

                if (
                    scheduled.status
                    == SchedulerStatus.LIMIT_REACHED
                ):

                    if scheduled.deferred != 1:

                        return report(
                            BatchStatus.SAFETY_STOP
                        )

                    self._admission.require_idle(
                        lease
                    )

                    self._identity.renew(lease)

                    continue

                status_map = {
                    SchedulerStatus.QUEUE_EXHAUSTED:
                        BatchStatus.COMPLETED,

                    SchedulerStatus.USER_INTERVENTION:
                        BatchStatus.USER_INTERVENTION,

                    SchedulerStatus.RECOVERY_REQUIRED:
                        BatchStatus.RECOVERY_REQUIRED,

                    SchedulerStatus.RATE_LIMITED:
                        BatchStatus.RATE_LIMITED,

                    SchedulerStatus.CANCELLED:
                        BatchStatus.CANCELLED,

                    SchedulerStatus.SAFETY_STOP:
                        BatchStatus.SAFETY_STOP,
                }

                return report(
                    status_map.get(
                        scheduled.status,
                        BatchStatus.SAFETY_STOP,
                    )
                )

            if self._queue.next_pending() is None:

                return report(
                    BatchStatus.COMPLETED
                )

            return report(
                BatchStatus.LIMIT_REACHED
            )

        except Exception:

            return report(
                BatchStatus.SAFETY_STOP
            )
