from test_batch_rotation import (
    environment,
    add_account,
    make_batch,
    MASTER,
    ORIGINAL,
    REPLACEMENT,
)

from vaultrotate.core.adapter_result import AdapterResult

from vaultrotate.core.rotation import RotationState

from vaultrotate.core.rotation_executor import ChangeOutcome

from vaultrotate.core.batch_rotation import BatchStatus


def test_session_invalidated_during_authentication(environment):

    task = add_account(environment, "demo")

    vault = environment["vault"]

    changes = []

    def authenticate(task):

        vault.lock()

        assert vault.unlock(MASTER)

        return AdapterResult.authenticated()

    def change(task, password):

        changes.append(task.id)

        return ChangeOutcome.CHANGED

    report = make_batch(
        environment,
        authentication=authenticate,
        change=change,
    ).run()

    assert report.status == BatchStatus.CANCELLED

    assert changes == []

    assert environment["journal"].count() == 0

    assert environment["queue"].get(
        task.id
    ).state == RotationState.PENDING


def test_invalidated_session_preserves_recovery(environment):

    task = add_account(environment, "demo")

    vault = environment["vault"]

    verifications = []

    def change(task, password):

        vault.lock()

        assert vault.unlock(MASTER)

        return ChangeOutcome.CHANGED

    def verify(task, password):

        verifications.append(task.id)

        return True

    report = make_batch(
        environment,
        change=change,
        verify=verify,
    ).run()

    assert report.status == BatchStatus.RECOVERY_REQUIRED

    assert verifications == []

    assert environment["journal"].count() == 1

    recovery = environment["journal"].get(task.id)

    assert (
        recovery.replacement_password.get_secret_value()
        == REPLACEMENT
    )

    credential = environment["store"].get(
        task.account_id
    )

    assert (
        credential.password.get_secret_value()
        == ORIGINAL
    )


def test_invalidated_verification_cannot_finalize(environment):

    task = add_account(environment, "demo")

    vault = environment["vault"]

    def verify(task, password):

        vault.lock()

        assert vault.unlock(MASTER)

        return True

    report = make_batch(
        environment,
        verify=verify,
    ).run()

    assert report.status == BatchStatus.RECOVERY_REQUIRED

    assert environment["journal"].count() == 1

    assert environment["queue"].get(
        task.id
    ).state != RotationState.COMPLETED

    credential = environment["store"].get(
        task.account_id
    )

    assert (
        credential.password.get_secret_value()
        == ORIGINAL
    )


def test_new_batch_can_run_after_safe_invalidation(environment):

    task = add_account(environment, "demo")

    vault = environment["vault"]

    def authenticate(task):

        vault.lock()

        assert vault.unlock(MASTER)

        return AdapterResult.authenticated()

    first = make_batch(
        environment,
        authentication=authenticate,
    ).run()

    assert first.status == BatchStatus.CANCELLED

    second = make_batch(environment).run()

    assert second.completed == 1

    assert environment["queue"].get(
        task.id
    ).state == RotationState.COMPLETED
