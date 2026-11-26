import pytest

from test_batch_rotation import (
    environment,
    add_account,
    make_batch,
)

from vaultrotate.core.adapter_result import AdapterResult

from vaultrotate.core.rotation import RotationState

from vaultrotate.core.batch_rotation import (
    BatchRotationError,
    BatchStatus,
)

from vaultrotate.core.rotation_scheduler import (
    SchedulerError,
)

from vaultrotate.core.rotation_executor import (
    RotationExecutorError,
)

from vaultrotate.storage.rotation_lock import (
    RotationLockBusyError,
    rotation_execution_lock,
)


def test_external_lock_blocks_batch(environment):

    task = add_account(environment, "demo")

    batch = make_batch(environment)

    with rotation_execution_lock(environment["path"]):

        with pytest.raises(BatchRotationError):

            batch.run()

    assert environment["queue"].get(
        task.id
    ).state == RotationState.PENDING

    assert environment["journal"].count() == 0


def test_external_lock_blocks_scheduler(environment):

    add_account(environment, "demo")

    batch = make_batch(environment)

    with rotation_execution_lock(environment["path"]):

        with pytest.raises(SchedulerError):

            batch._scheduler.run()


def test_external_lock_blocks_executor(environment):

    task = add_account(environment, "demo")

    environment["versions"].bind(task.id)

    batch = make_batch(environment)

    with rotation_execution_lock(environment["path"]):

        with pytest.raises(RotationExecutorError):

            batch._executor.execute(task.id)

    assert environment["journal"].count() == 0


def test_batch_holds_lock_during_authentication(
    environment,
):

    add_account(environment, "demo")

    def authenticate(task):

        with pytest.raises(RotationLockBusyError):

            with rotation_execution_lock(
                environment["path"]
            ):
                pass

        return AdapterResult.authenticated()

    report = make_batch(
        environment,
        authentication=authenticate,
    ).run()

    assert report.completed == 1


def test_competing_batch_blocked_during_authentication(
    environment,
):

    add_account(environment, "demo")

    competitor = make_batch(environment)

    def authenticate(task):

        with pytest.raises(BatchRotationError):

            competitor.run()

        return AdapterResult.authenticated()

    report = make_batch(
        environment,
        authentication=authenticate,
    ).run()

    assert report.completed == 1


def test_successful_batch_releases_lock(environment):

    add_account(environment, "demo")

    report = make_batch(environment).run()

    assert report.completed == 1

    with rotation_execution_lock(
        environment["path"]
    ) as lease:

        assert lease.active


def test_cancelled_batch_releases_lock(environment):

    add_account(environment, "demo")

    report = make_batch(environment).run(
        cancellation_callback=lambda: True
    )

    assert report.status == BatchStatus.CANCELLED

    with rotation_execution_lock(
        environment["path"]
    ) as lease:

        assert lease.active


def test_adapter_exception_releases_lock(environment):

    add_account(environment, "demo")

    def authenticate(task):

        raise RuntimeError(
            "Simulated authentication failure"
        )

    report = make_batch(
        environment,
        authentication=authenticate,
    ).run()

    assert report.status == BatchStatus.SAFETY_STOP

    with rotation_execution_lock(
        environment["path"]
    ) as lease:

        assert lease.active


def test_batch_can_retry_after_lock_contention(environment):

    add_account(environment, "demo")

    batch = make_batch(environment)

    with rotation_execution_lock(environment["path"]):

        with pytest.raises(BatchRotationError):

            batch.run()

    report = batch.run()

    assert report.completed == 1
