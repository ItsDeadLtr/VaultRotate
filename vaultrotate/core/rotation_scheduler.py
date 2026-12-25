from vaultrotate.storage.execution_admission import (
    ExecutionAdmissionController,
)

from vaultrotate.storage.execution_identity import (
    ExecutionIdentityController,
)

from vaultrotate.storage.rotation_version import (
    RotationVersionStore,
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

from vaultrotate.core.adapter_result import (
    AdapterOutcome,
    AdapterResult,
)

from vaultrotate.core.authentication_challenge import (
    ChallengeType,
    ChallengeStage,
    RotationMode,
    ChallengeDisposition,
    determine_disposition,
)


class SchedulerError(RuntimeError):
    pass


class SchedulerStatus(str, Enum):

    QUEUE_EXHAUSTED = "Queue exhausted"

    READY_FOR_ROTATION = "Ready for protected rotation"

    USER_INTERVENTION = "User intervention required"

    RECOVERY_REQUIRED = "Recovery required"

    SAFETY_STOP = "Safety stop"

    RATE_LIMITED = "Rate limited"

    CANCELLED = "Cancelled"

    LIMIT_REACHED = "Batch limit reached"


class SchedulerEventType(str, Enum):

    SELECTED = "Account selected"

    AUTHENTICATED = "Authentication successful"

    DEFERRED = "Account deferred"

    INTERVENTION_REQUIRED = "Intervention required"

    SAFETY_STOP = "Safety stop"


@dataclass(frozen=True)
class SchedulerEvent:

    task_id: str
    account_id: str
    event_type: SchedulerEventType


@dataclass(frozen=True)
class SchedulerReport:

    status: SchedulerStatus

    attempted: int

    deferred: int

    events: tuple[SchedulerEvent, ...]

    ready_task_id: str | None = None


class RotationScheduler:

    def __init__(
        self,
        queue,
        deferral_controller,
        reconciler,
        adapter,
    ):

        self._queue = queue
        self._deferral = deferral_controller
        self._reconciler = reconciler
        self._adapter = adapter

        repository = queue._repository
        journal = repository._journal

        self._versions = RotationVersionStore(
            journal,
            repository,
        )

        self._admission = ExecutionAdmissionController(
            journal,
            repository,
            self._versions,
        )

        self._identity = ExecutionIdentityController(
            journal,
            repository,
            self._versions,
        )


        self._run_lock = Lock()

        if (
            queue._repository
            is not deferral_controller._repository
            or queue._repository
            is not reconciler._repository
        ):
            raise SchedulerError(
                "Scheduler vault session mismatch."
            )

        if not callable(adapter):
            raise SchedulerError(
                "Authentication adapter must be callable."
            )

    def run(
        self,
        *,
        mode=RotationMode.UNATTENDED,
        max_accounts=100,
        cancellation_callback=None,
        _lease=None,
    ):

        if not isinstance(mode, RotationMode):
            raise SchedulerError(
                "Invalid rotation mode."
            )

        if (
            type(max_accounts) is not int
            or not 1 <= max_accounts <= 10000
        ):
            raise SchedulerError(
                "Invalid batch account limit."
            )

        if (
            cancellation_callback is not None
            and not callable(cancellation_callback)
        ):
            raise SchedulerError(
                "Invalid cancellation callback."
            )

        if not self._run_lock.acquire(
            blocking=False
        ):
            raise SchedulerError(
                "Scheduler is already running."
            )

        try:

            try:
                with rotation_execution_lock(self._queue._repository._journal._path, lease=_lease, vault=self._queue._repository._journal._vault) as lease:
                    return self._run(
                        mode,
                        max_accounts,
                        ownership_cancellation_callback(lease, self._queue._repository._journal._path, self._queue._repository._journal._vault, cancellation_callback),
                        lease,
                    )

            except RotationLockError as error:
                raise SchedulerError(str(error)) from None

        finally:

            self._run_lock.release()

    def _run(
        self,
        mode,
        max_accounts,
        cancellation_callback,
        lease,
    ):

        events = []

        attempted = 0
        deferred = 0

        def report(status, ready_task_id=None):

            return SchedulerReport(
                status=status,
                attempted=attempted,
                deferred=deferred,
                events=tuple(events),
                ready_task_id=ready_task_id,
            )

        def add_event(task, event_type):

            events.append(
                SchedulerEvent(
                    task_id=task.id,
                    account_id=task.account_id,
                    event_type=event_type,
                )
            )

        def cancelled():

            return (
                cancellation_callback is not None
                and cancellation_callback()
            )

        def require_consistent_queue():

            reconciliation = (
                self._reconciler.inspect()
            )

            return not reconciliation.requires_attention

        try:

            while attempted < max_accounts:

                if cancelled():
                    return report(
                        SchedulerStatus.CANCELLED
                    )

                if not require_consistent_queue():
                    return report(
                        SchedulerStatus.RECOVERY_REQUIRED
                    )

                self._admission.require_idle(lease)

                task = self._queue.next_pending()

                if task is None:

                    return report(
                        SchedulerStatus.QUEUE_EXHAUSTED
                    )

                if task.state != RotationState.PENDING:

                    return report(
                        SchedulerStatus.SAFETY_STOP
                    )

                add_event(
                    task,
                    SchedulerEventType.SELECTED,
                )

                attempted += 1

                require_execution_account_allowed(
                    self._queue._repository._journal,
                    lease,
                    task.id,
                    AccountOperation.AUTHENTICATE,
                )

                self._versions.bind(task.id)

                claim = self._admission.admit(
                    lease,
                    task.id,
                )

                if (
                    self._admission.require_authentication_owner(
                        lease,
                        task.id,
                    )
                    != claim
                ):
                    raise SchedulerError(
                        "Authentication ownership mismatch."
                    )

                result = self._adapter(task)

                if (
                    self._admission.require_authentication_owner(
                        lease,
                        task.id,
                    )
                    != claim
                ):
                    raise SchedulerError(
                        "Authentication ownership changed."
                    )


                if not isinstance(
                    result,
                    AdapterResult,
                ):

                    add_event(
                        task,
                        SchedulerEventType.SAFETY_STOP,
                    )

                    return report(
                        SchedulerStatus.SAFETY_STOP
                    )

                if result.outcome in {
                    AdapterOutcome.ERROR,
                    AdapterOutcome.UNCERTAIN,
                }:

                    add_event(
                        task,
                        SchedulerEventType.SAFETY_STOP,
                    )

                    return report(
                        SchedulerStatus.SAFETY_STOP
                    )

                if not require_consistent_queue():
                    return report(
                        SchedulerStatus.RECOVERY_REQUIRED
                    )

                current = self._queue.get(task.id)

                if current != task:

                    add_event(
                        task,
                        SchedulerEventType.SAFETY_STOP,
                    )

                    return report(
                        SchedulerStatus.SAFETY_STOP
                    )

                if cancelled():
                    return report(
                        SchedulerStatus.CANCELLED
                    )

                if (
                    result.outcome
                    == AdapterOutcome.AUTHENTICATED
                ):

                    add_event(
                        task,
                        SchedulerEventType.AUTHENTICATED,
                    )

                    return report(
                        SchedulerStatus.READY_FOR_ROTATION,
                        ready_task_id=task.id,
                    )

                require_execution_account_allowed(
                    self._queue._repository._journal,
                    lease,
                    task.id,
                    AccountOperation.HANDLE_CHALLENGE,
                )

                disposition = determine_disposition(
                    result.challenge_type,
                    result.stage,
                    mode,
                )

                if (
                    disposition
                    == ChallengeDisposition.RECOVERY
                ):

                    add_event(
                        task,
                        SchedulerEventType.SAFETY_STOP,
                    )

                    return report(
                        SchedulerStatus.RECOVERY_REQUIRED
                    )

                if (
                    disposition
                    == ChallengeDisposition.PAUSE
                ):

                    add_event(
                        task,
                        SchedulerEventType.INTERVENTION_REQUIRED,
                    )

                    return report(
                        SchedulerStatus.USER_INTERVENTION
                    )

                if result.stage not in {
                    ChallengeStage.LOGIN,
                    ChallengeStage.PRE_CHANGE,
                }:

                    return report(
                        SchedulerStatus.RECOVERY_REQUIRED
                    )

                require_execution_account_allowed(
                    self._queue._repository._journal,
                    lease,
                    task.id,
                    AccountOperation.HANDLE_CHALLENGE,
                )

                self._deferral.defer(
                    task.id,
                    result.challenge_type,
                    result.stage,
                    mode, lease=lease)

                deferred += 1

                self._admission.require_idle(
                    lease
                )


                add_event(
                    task,
                    SchedulerEventType.DEFERRED,
                )

                if (
                    result.challenge_type
                    == ChallengeType.RATE_LIMITED
                ):

                    return report(
                        SchedulerStatus.RATE_LIMITED
                    )

                if mode == RotationMode.ATTENDED:

                    return report(
                        SchedulerStatus.USER_INTERVENTION
                    )


                if attempted < max_accounts:

                    self._identity.renew(lease)


            return report(
                SchedulerStatus.LIMIT_REACHED
            )

        except Exception:

            return report(
                SchedulerStatus.SAFETY_STOP
            )
