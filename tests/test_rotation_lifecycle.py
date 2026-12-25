import pytest

from pydantic import SecretStr

from vaultrotate.storage.vault import Vault
from vaultrotate.storage.recovery_journal import (
    RecoveryJournal,
    RecoveryJournalError,
)

from vaultrotate.core.rotation import RotationState
from vaultrotate.core.rotation_queue import RotationQueue
from vaultrotate.core.rotation_lifecycle import (
    RotationLifecycle,
    RotationLifecycleError,
)


MASTER = "Dummy-Master-Password!2026"
REPLACEMENT = "Dummy-New-Rotation-Password!2026"


@pytest.fixture
def environment(tmp_path):
    path = tmp_path / "vault.db"

    vault = Vault(path)
    vault.create(MASTER)

    journal = RecoveryJournal(vault, path)
    journal.initialize()

    queue = RotationQueue()
    task = queue.add("dummy-account", 100)

    lifecycle = RotationLifecycle(
        queue,
        journal,
    )

    yield vault, journal, queue, task, lifecycle

    vault.lock()


def test_stage_replacement(environment):
    _, journal, queue, task, lifecycle = environment

    lifecycle.stage_replacement(
        task.id,
        REPLACEMENT,
    )

    assert journal.count() == 1

    assert (
        queue.get(task.id).state
        == RotationState.GENERATED
    )


def test_staged_password_matches(environment):
    _, journal, _, task, lifecycle = environment

    lifecycle.stage_replacement(
        task.id,
        REPLACEMENT,
    )

    record = journal.get(task.id)

    assert (
        record.replacement_password.get_secret_value()
        == REPLACEMENT
    )


def test_stage_failure_keeps_pending(
    environment,
    monkeypatch,
):
    _, journal, queue, task, lifecycle = environment

    def failed_stage(*args, **kwargs):
        raise RecoveryJournalError(
            "Simulated storage failure."
        )

    monkeypatch.setattr(
        journal,
        "stage",
        failed_stage,
    )

    with pytest.raises(RotationLifecycleError):
        lifecycle.stage_replacement(
            task.id,
            REPLACEMENT,
        )

    assert (
        queue.get(task.id).state
        == RotationState.PENDING
    )

    assert journal.count() == 0


def test_cannot_prepare_pending_task(environment):
    _, _, _, task, lifecycle = environment

    with pytest.raises(RotationLifecycleError):
        lifecycle.prepare_website_change(
            task.id
        )


def test_prepare_returns_secretstr(environment):
    _, _, _, task, lifecycle = environment

    lifecycle.stage_replacement(
        task.id,
        REPLACEMENT,
    )

    password = lifecycle.prepare_website_change(
        task.id
    )

    assert isinstance(password, SecretStr)

    assert (
        password.get_secret_value()
        == REPLACEMENT
    )


def test_prepare_enters_recovery_state(environment):
    _, _, queue, task, lifecycle = environment

    lifecycle.stage_replacement(
        task.id,
        REPLACEMENT,
    )

    lifecycle.prepare_website_change(task.id)

    assert (
        queue.get(task.id).state
        == RotationState.RECOVERY_REQUIRED
    )


def test_missing_recovery_blocks_preparation(
    environment,
):
    _, _, queue, task, lifecycle = environment

    queue.advance(
        task.id,
        RotationState.GENERATED,
    )

    with pytest.raises(RotationLifecycleError):
        lifecycle.prepare_website_change(
            task.id
        )


def test_confirm_website_changed(environment):
    _, _, _, task, lifecycle = environment

    lifecycle.stage_replacement(
        task.id,
        REPLACEMENT,
    )

    lifecycle.prepare_website_change(task.id)

    updated = lifecycle.confirm_website_changed(
        task.id
    )

    assert updated.state == RotationState.CHANGED


def test_cannot_confirm_unprepared_change(environment):
    _, _, _, task, lifecycle = environment

    lifecycle.stage_replacement(
        task.id,
        REPLACEMENT,
    )

    with pytest.raises(RotationLifecycleError):
        lifecycle.confirm_website_changed(
            task.id
        )


def test_confirm_verification(environment):
    _, journal, _, task, lifecycle = environment

    lifecycle.stage_replacement(
        task.id,
        REPLACEMENT,
    )

    lifecycle.prepare_website_change(task.id)
    lifecycle.confirm_website_changed(task.id)

    updated = lifecycle.confirm_password_verified(
        task.id
    )

    assert updated.state == RotationState.VERIFIED

    # Verification must not delete recovery data.
    assert journal.count() == 1


def test_verify_from_recovery(environment):
    _, _, _, task, lifecycle = environment

    lifecycle.stage_replacement(
        task.id,
        REPLACEMENT,
    )

    lifecycle.prepare_website_change(task.id)

    updated = lifecycle.confirm_password_verified(
        task.id
    )

    assert updated.state == RotationState.VERIFIED


def test_pending_cancellation(environment):
    _, _, _, task, lifecycle = environment

    updated = lifecycle.cancel(task.id)

    assert updated.state == RotationState.CANCELLED


def test_staged_cancellation_blocked(environment):
    _, journal, _, task, lifecycle = environment

    lifecycle.stage_replacement(
        task.id,
        REPLACEMENT,
    )

    with pytest.raises(RotationLifecycleError):
        lifecycle.cancel(task.id)

    assert journal.count() == 1


def test_failure_preserves_replacement(environment):
    _, journal, _, task, lifecycle = environment

    lifecycle.stage_replacement(
        task.id,
        REPLACEMENT,
    )

    result = lifecycle.record_failure(task.id)

    assert result.needs_recovery
    assert journal.count() == 1


def test_repeated_failure_is_safe(environment):
    _, _, _, task, lifecycle = environment

    lifecycle.stage_replacement(
        task.id,
        REPLACEMENT,
    )

    lifecycle.prepare_website_change(task.id)

    first = lifecycle.record_failure(task.id)
    second = lifecycle.record_failure(task.id)

    assert first == second


def test_recover_replacement(environment):
    _, _, _, task, lifecycle = environment

    lifecycle.stage_replacement(
        task.id,
        REPLACEMENT,
    )

    lifecycle.prepare_website_change(task.id)

    result = lifecycle.recover_replacement(
        task.id
    )

    assert (
        result.get_secret_value()
        == REPLACEMENT
    )


def test_locked_vault_blocks_recovery(environment):
    vault, _, _, task, lifecycle = environment

    lifecycle.stage_replacement(
        task.id,
        REPLACEMENT,
    )

    lifecycle.prepare_website_change(task.id)

    vault.lock()

    with pytest.raises(RecoveryJournalError):
        lifecycle.recover_replacement(
            task.id
        )


def test_missing_task_rejected(environment):
    _, _, _, _, lifecycle = environment

    with pytest.raises(RotationLifecycleError):
        lifecycle.prepare_website_change(
            "missing-task"
        )


def test_duplicate_staging_blocked(environment):
    _, journal, _, task, lifecycle = environment

    lifecycle.stage_replacement(
        task.id,
        REPLACEMENT,
    )

    with pytest.raises(RotationLifecycleError):
        lifecycle.stage_replacement(
            task.id,
            "DifferentPassword!",
        )

    assert journal.count() == 1


def test_password_not_exposed_in_repr(environment):
    _, _, _, task, lifecycle = environment

    lifecycle.stage_replacement(
        task.id,
        REPLACEMENT,
    )

    password = lifecycle.prepare_website_change(
        task.id
    )

    assert REPLACEMENT not in repr(password)


def test_account_mismatch_blocks_preparation(
    environment,
):
    _, journal, queue, task, lifecycle = environment

    journal.stage(
        task.id,
        "different-account",
        REPLACEMENT,
    )

    queue.advance(
        task.id,
        RotationState.GENERATED,
    )

    with pytest.raises(RotationLifecycleError):
        lifecycle.prepare_website_change(
            task.id
        )
