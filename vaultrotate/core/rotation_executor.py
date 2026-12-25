from vaultrotate.storage.execution_admission import (
    ExecutionAdmissionController,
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

import secrets

from dataclasses import dataclass
from enum import Enum
from threading import Lock

from vaultrotate.core.rotation import RotationState


class RotationExecutorError(RuntimeError):
    pass


class ChangeOutcome(str, Enum):

    CHANGED = "Password changed"
    REJECTED = "Password change rejected"
    UNCERTAIN = "Password change uncertain"
    AUTHENTICATION_REQUIRED = "Authentication required"


class ExecutionStatus(str, Enum):

    COMPLETED = "Rotation completed"
    RECOVERY_REQUIRED = "Recovery required"
    SAFETY_STOP = "Safety stop"
    CANCELLED = "Cancelled"


class ExecutionStage(str, Enum):

    PREFLIGHT = "Preflight validation"
    GENERATION = "Password generation"
    STAGING = "Secure password staging"
    PREPARATION = "Change preparation"
    CHANGE = "Password change"
    VERIFICATION = "Password verification"
    FINALIZATION = "Atomic finalization"
    COMPLETE = "Completed"


@dataclass(frozen=True)
class ExecutionReport:

    task_id: str
    status: ExecutionStatus
    stage: ExecutionStage

    change_outcome: ChangeOutcome | None = None

    @property
    def completed(self):

        return (
            self.status
            == ExecutionStatus.COMPLETED
        )

    @property
    def requires_recovery(self):

        return (
            self.status
            == ExecutionStatus.RECOVERY_REQUIRED
        )


def generate_replacement():

    return secrets.token_urlsafe(32)


class ProtectedRotationExecutor:

    def __init__(
        self,
        queue,
        versions,
        protected_rotation,
        committer,
        change_adapter,
        verification_adapter,
        *,
        password_factory=generate_replacement,
    ):

        repository = queue._repository

        if (
            versions._repository is not repository
            or protected_rotation._repository
            is not repository
            or protected_rotation._versions
            is not versions
            or committer._repository
            is not repository
            or committer._versions
            is not versions
            or protected_rotation._journal
            is not versions._journal
            or committer._journal
            is not versions._journal
        ):

            raise RotationExecutorError(
                "Rotation executor vault session mismatch."
            )

        for adapter in (
            change_adapter,
            verification_adapter,
            password_factory,
        ):

            if not callable(adapter):

                raise RotationExecutorError(
                    "Invalid executor adapter."
                )

        self._queue = queue
        self._versions = versions

        self._admission = ExecutionAdmissionController(
            versions._journal,
            versions._repository,
            versions,
        )

        self._protected = protected_rotation
        self._committer = committer

        self._change_adapter = change_adapter
        self._verification_adapter = verification_adapter
        self._password_factory = password_factory

        self._run_lock = Lock()

    def execute(
        self,
        task_id,
        *,
        cancellation_callback=None,
        _lease=None,
    ):

        if (
            not isinstance(task_id, str)
            or not task_id.strip()
        ):

            raise RotationExecutorError(
                "Invalid rotation task identifier."
            )

        if (
            cancellation_callback is not None
            and not callable(cancellation_callback)
        ):

            raise RotationExecutorError(
                "Invalid cancellation callback."
            )

        if not self._run_lock.acquire(
            blocking=False
        ):

            raise RotationExecutorError(
                "Rotation executor is already running."
            )

        try:

            try:
                with rotation_execution_lock(self._versions._journal._path, lease=_lease, vault=self._versions._journal._vault) as lease:
                    return self._execute(
                        task_id,
                        ownership_cancellation_callback(lease, self._versions._journal._path, self._versions._journal._vault, cancellation_callback),
                        lease,
                    )

            except RotationLockError as error:
                raise RotationExecutorError(str(error)) from None

        finally:

            self._run_lock.release()

    def _execute(
        self,
        task_id,
        cancellation_callback,
        lease,
    ):

        stage = ExecutionStage.PREFLIGHT

        recovery_possible = False

        replacement = None

        change_outcome = None

        def report(status):

            return ExecutionReport(
                task_id=task_id,
                status=status,
                stage=stage,
                change_outcome=change_outcome,
            )

        def cancelled():

            return (
                cancellation_callback is not None
                and cancellation_callback()
            )

        try:

            task = self._queue.get(task_id)

            if task is None:

                return report(
                    ExecutionStatus.SAFETY_STOP
                )

            if task.state != RotationState.PENDING:

                if task.state in {
                    RotationState.GENERATED,
                    RotationState.CHANGED,
                    RotationState.VERIFIED,
                    RotationState.SAVED,
                    RotationState.RECOVERY_REQUIRED,
                }:

                    return report(
                        ExecutionStatus.RECOVERY_REQUIRED
                    )

                return report(
                    ExecutionStatus.SAFETY_STOP
                )

            if cancelled():

                return report(
                    ExecutionStatus.CANCELLED
                )

            binding = self._versions.get(task_id)

            if (
                binding is None
                or binding.account_id != task.account_id
            ):

                return report(
                    ExecutionStatus.SAFETY_STOP
                )

            if not self._versions.compare(
                task_id
            ).matches:

                return report(
                    ExecutionStatus.SAFETY_STOP
                )

            claim = (
                self._admission.require_generation_owner(
                    lease,
                    task_id,
                )
            )

            stage = ExecutionStage.GENERATION

            require_execution_account_allowed(
                self._versions._journal,
                lease,
                task_id,
                AccountOperation.CHANGE_PASSWORD,
            )

            replacement = self._password_factory()

            if (
                self._admission.require_generation_owner(
                    lease,
                    task_id,
                )
                != claim
            ):
                raise RotationExecutorError(
                    "Generation ownership changed."
                )


            if (
                not isinstance(replacement, str)
                or not 16 <= len(replacement) <= 128
            ):

                return report(
                    ExecutionStatus.SAFETY_STOP
                )

            if cancelled():

                return report(
                    ExecutionStatus.CANCELLED
                )

            stage = ExecutionStage.STAGING

            recovery_possible = True

            require_execution_account_allowed(
                self._versions._journal,
                lease,
                task_id,
                AccountOperation.CHANGE_PASSWORD,
            )

            self._protected.stage_replacement(
                task_id,
                replacement, lease=lease)

            replacement = None

            if cancelled():

                return report(
                    ExecutionStatus.RECOVERY_REQUIRED
                )

            stage = ExecutionStage.PREPARATION

            require_execution_account_allowed(
                self._versions._journal,
                lease,
                task_id,
                AccountOperation.CHANGE_PASSWORD,
            )

            replacement = (
                self._protected.prepare_website_change(
                    task_id, lease=lease)
            )

            if cancelled():

                return report(
                    ExecutionStatus.RECOVERY_REQUIRED
                )

            stage = ExecutionStage.CHANGE

            require_execution_account_allowed(
                self._versions._journal,
                lease,
                task_id,
                AccountOperation.CHANGE_PASSWORD,
            )

            if (
                self._admission.require_submission_owner(
                    lease,
                    task_id,
                )
                != claim
            ):
                raise RotationExecutorError(
                    "Submission ownership mismatch."
                )

            result = self._change_adapter(
                task,
                replacement,
            )

            if not isinstance(
                result,
                ChangeOutcome,
            ):

                return report(
                    ExecutionStatus.RECOVERY_REQUIRED
                )

            change_outcome = result

            if result != ChangeOutcome.CHANGED:

                return report(
                    ExecutionStatus.RECOVERY_REQUIRED
                )

            require_execution_account_allowed(
                self._versions._journal,
                lease,
                task_id,
                AccountOperation.CHANGE_PASSWORD,
            )

            self._protected.confirm_website_changed(
                task_id, lease=lease)

            if cancelled():

                return report(
                    ExecutionStatus.RECOVERY_REQUIRED
                )

            stage = ExecutionStage.VERIFICATION

            require_execution_account_allowed(
                self._versions._journal,
                lease,
                task_id,
                AccountOperation.VERIFY_PASSWORD,
            )

            if (
                self._admission.require_verification_owner(
                    lease,
                    task_id,
                )
                != claim
            ):
                raise RotationExecutorError(
                    "Verification ownership mismatch."
                )

            verified = self._verification_adapter(
                task,
                replacement,
            )

            if verified is not True:

                return report(
                    ExecutionStatus.RECOVERY_REQUIRED
                )

            require_execution_account_allowed(
                self._versions._journal,
                lease,
                task_id,
                AccountOperation.VERIFY_PASSWORD,
            )

            self._protected.confirm_password_verified(
                task_id, lease=lease)

            if cancelled():

                return report(
                    ExecutionStatus.RECOVERY_REQUIRED
                )

            stage = ExecutionStage.FINALIZATION

            require_execution_account_allowed(
                self._versions._journal,
                lease,
                task_id,
                AccountOperation.CHANGE_PASSWORD,
            )

            completed = self._committer.finalize(
                task_id,
                lease=lease,
            )

            if (
                completed.state
                != RotationState.COMPLETED
            ):

                return report(
                    ExecutionStatus.RECOVERY_REQUIRED
                )

            self._admission.require_idle(lease)

            stage = ExecutionStage.COMPLETE

            return report(
                ExecutionStatus.COMPLETED
            )

        except Exception:

            return report(
                ExecutionStatus.RECOVERY_REQUIRED
                if recovery_possible
                else ExecutionStatus.SAFETY_STOP
            )

        finally:

            replacement = None
