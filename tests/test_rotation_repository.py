from vaultrotate.core.models import Credential
from vaultrotate.storage.credentials import CredentialStore

import pytest

from vaultrotate.core.rotation import (
    RotationState,
    RotationTransitionError,
    create_rotation_task,
    transition,
    cancel_rotation,
)

from vaultrotate.storage.vault import Vault

from vaultrotate.storage.recovery_journal import (
    RecoveryJournal,
    RecoveryJournalError,
)

from vaultrotate.storage.rotation_repository import (
    RotationRepository,
    RotationRepositoryError,
)


MASTER = "Dummy-Master-Password!2026"


@pytest.fixture
def environment(tmp_path):
    path = tmp_path / "vault.db"

    vault = Vault(path)
    vault.create(MASTER)

    for account_id in ('dummy-account', 'account-one', 'account-two', 'low', 'critical', 'high', 'first', 'second'):
        CredentialStore(vault).add(
            Credential(
                id=account_id,
                name="Dummy Rotation Account",
                url="https://example.invalid",
                username="dummy-user",
                password="Dummy-Original-Password!2026",
            )
        )

    journal = RecoveryJournal(vault, path)
    journal.initialize()

    repository = RotationRepository(journal)
    repository.initialize()

    yield vault, path, journal, repository

    vault.lock()


def task(account_id="dummy-account", score=80):
    return create_rotation_task(
        account_id,
        score,
    )


def test_initialize(environment):
    *_, repository = environment

    assert repository.count() == 0


def test_initialize_idempotent(environment):
    *_, repository = environment

    repository.add(task())
    repository.initialize()

    assert repository.count() == 1


def test_add_task(environment):
    *_, repository = environment

    original = task()

    repository.add(original)

    assert repository.count() == 1


def test_get_task(environment):
    *_, repository = environment

    original = task()
    repository.add(original)

    assert repository.get(original.id) == original


def test_missing_task(environment):
    *_, repository = environment

    assert repository.get("missing") is None


def test_duplicate_task_id(environment):
    *_, repository = environment

    original = task()
    repository.add(original)

    with pytest.raises(RotationRepositoryError):
        repository.add(original)

    assert repository.count() == 1


def test_duplicate_active_account(environment):
    *_, repository = environment

    repository.add(task())

    with pytest.raises(RotationRepositoryError):
        repository.add(task())

    assert repository.count() == 1


def test_multiple_accounts(environment):
    *_, repository = environment

    repository.add(task("account-one"))
    repository.add(task("account-two"))

    assert repository.count() == 2


def test_priority_order(environment):
    *_, repository = environment

    repository.add(task("low", 25))
    repository.add(task("critical", 100))
    repository.add(task("high", 75))

    scores = [
        item.risk_score
        for item in repository.list_tasks()
    ]

    assert scores == [100, 75, 25]


def test_update_state(environment):

    *_, repository = environment

    original = task()

    repository.add(original)

    updated = transition(
        original,
        RotationState.CANCELLED,
    )

    repository.update(original, updated)

    assert repository.get(original.id) == updated


def test_invalid_transition(environment):
    from dataclasses import replace

    *_, repository = environment

    original = task()
    repository.add(original)

    invalid = replace(
        original,
        state=RotationState.COMPLETED,
    )

    with pytest.raises(RotationTransitionError):
        repository.update(original, invalid)

    assert repository.get(original.id) == original


def test_stale_update_rejected(environment):

    *_, repository = environment

    original = task()

    repository.add(original)

    cancelled = cancel_rotation(original)

    repository.update(original, cancelled)

    stale_failure = transition(
        original,
        RotationState.FAILED,
    )

    with pytest.raises(RotationRepositoryError):

        repository.update(
            original,
            stale_failure,
        )

    assert repository.get(original.id) == cancelled


def test_identity_change_rejected(environment):
    from dataclasses import replace

    *_, repository = environment

    original = task()
    repository.add(original)

    updated = replace(
        cancel_rotation(original),
        account_id="different-account",
    )

    with pytest.raises(RotationRepositoryError):
        repository.update(original, updated)


def test_cancelled_account_can_retry(environment):
    *_, repository = environment

    original = task()
    repository.add(original)

    cancelled = cancel_rotation(original)

    repository.update(original, cancelled)

    replacement = task()
    repository.add(replacement)

    assert repository.count() == 2

    assert (
        repository.active_for_account(
            original.account_id
        )
        == replacement
    )


def test_active_for_account(environment):
    *_, repository = environment

    original = task()
    repository.add(original)

    assert (
        repository.active_for_account(
            original.account_id
        )
        == original
    )


def test_pending_tasks(environment):
    *_, repository = environment

    first = task("first")
    second = task("second")

    repository.add(first)
    repository.add(second)

    repository.update(
        first,
        cancel_rotation(first),
    )

    assert repository.pending_tasks() == (second,)


def test_reopen_repository(environment):
    _, _, journal, repository = environment

    original = task()
    repository.add(original)

    reopened = RotationRepository(journal)

    assert reopened.get(original.id) == original


def test_reopen_vault(environment):
    vault, path, _, repository = environment

    original = task()
    repository.add(original)

    vault.lock()

    reopened = Vault(path)
    reopened.unlock(MASTER)

    try:
        journal = RecoveryJournal(reopened, path)

        restored = RotationRepository(journal)

        assert restored.get(original.id) == original

    finally:
        reopened.lock()


def test_locked_vault_blocks_read(environment):
    vault, _, _, repository = environment

    vault.lock()

    with pytest.raises(RecoveryJournalError):
        repository.list_tasks()


def test_locked_vault_blocks_write(environment):
    vault, _, _, repository = environment

    vault.lock()

    with pytest.raises(RecoveryJournalError):
        repository.add(task())


def test_locked_vault_blocks_update(environment):
    vault, _, _, repository = environment

    original = task()
    repository.add(original)

    vault.lock()

    with pytest.raises(RecoveryJournalError):
        repository.update(
            original,
            cancel_rotation(original),
        )


def test_non_pending_task_rejected(environment):
    *_, repository = environment

    original = task()

    generated = transition(
        original,
        RotationState.GENERATED,
    )

    with pytest.raises(RotationRepositoryError):
        repository.add(generated)


def test_recovery_blocks_new_task(environment):
    _, _, journal, repository = environment

    journal.stage(
        "previous-task",
        "dummy-account",
        "Dummy-Recovery-Password!",
    )

    with pytest.raises(RotationRepositoryError):
        repository.add(task())

    assert repository.count() == 0
