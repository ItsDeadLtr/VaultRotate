from owned_rotation_helpers import rotation_owner


from vaultrotate.core.protected_rotation import ProtectedRotation
from vaultrotate.storage.rotation_version import RotationVersionStore

from vaultrotate.storage.credentials import CredentialStore

import pytest

from vaultrotate.core.models import Credential

from vaultrotate.core.rotation import (
    RotationState,
    RotationTransitionError,
)

from vaultrotate.core.rotation_queue import (
    RotationQueueError,
)

from vaultrotate.core.persistent_rotation_queue import (
    PersistentRotationQueue,
)

from vaultrotate.core.rotation_lifecycle import (
    RotationLifecycle,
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

from vaultrotate.security.security_analysis import (
    analyze_credentials,
)


MASTER = "Dummy-Master-Password!2026"
REPLACEMENT = "Dummy-Replacement-Password!2026"


@pytest.fixture
def environment(tmp_path):
    path = tmp_path / "vault.db"

    vault = Vault(path)
    vault.create(MASTER)

    for account_id in ('dummy-account', 'medium', 'critical', 'high', 'first', 'second', 'third'):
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

    queue = PersistentRotationQueue(repository)

    yield vault, path, journal, repository, queue

    vault.lock()


def test_empty_queue(environment):
    *_, queue = environment

    assert len(queue) == 0
    assert queue.next_pending() is None


def test_add_task(environment):
    *_, queue = environment

    task = queue.add("dummy-account", 80)

    assert len(queue) == 1
    assert task.state == RotationState.PENDING


def test_retrieve_task(environment):
    *_, queue = environment

    task = queue.add("dummy-account", 80)

    assert queue.get(task.id) == task


def test_missing_task(environment):
    *_, queue = environment

    assert queue.get("missing") is None


def test_duplicate_prevention(environment):
    *_, queue = environment

    queue.add("dummy-account", 80)

    with pytest.raises(RotationQueueError):
        queue.add("dummy-account", 100)


def test_risk_ordering(environment):
    *_, queue = environment

    queue.add("medium", 30)
    queue.add("critical", 100)
    queue.add("high", 60)

    scores = [
        task.risk_score
        for task in queue.list_tasks()
    ]

    assert scores == [100, 60, 30]


def test_next_pending(environment):
    *_, queue = environment

    queue.add("medium", 30)
    critical = queue.add("critical", 100)

    assert queue.next_pending() == critical


def test_advance_task(environment):

    *_, queue = environment

    task = queue.add("dummy-account", 100)

    with pytest.raises(RotationRepositoryError):

        queue.advance(
            task.id,
            RotationState.GENERATED,
        )

    assert queue.get(task.id) == task


def test_invalid_transition(environment):
    *_, queue = environment

    task = queue.add("dummy-account", 100)

    with pytest.raises(RotationTransitionError):
        queue.advance(
            task.id,
            RotationState.COMPLETED,
        )

    assert queue.get(task.id) == task


def test_cancel_task(environment):
    *_, queue = environment

    task = queue.add("dummy-account", 80)

    updated = queue.cancel(task.id)

    assert updated.state == RotationState.CANCELLED


def test_fail_task(environment):
    *_, queue = environment

    task = queue.add("dummy-account", 80)

    updated = queue.fail(task.id)

    assert updated.state == RotationState.FAILED


def test_statistics(environment, rotation_owner):

    vault, path, journal, repository, queue = environment

    create_test_account(environment, "first")

    first = queue.add("first", 100)
    second = queue.add("second", 80)
    queue.add("third", 50)

    lifecycle = build_protected_lifecycle(
        journal,
        repository,
        first,
    )

    queue.cancel(second.id)

    lease = rotation_owner.start(lifecycle, first.id)

    lifecycle.stage_replacement(
        first.id,
        REPLACEMENT,
        lease=lease,
    )

    stats = queue.statistics()

    assert stats.total == 3
    assert stats.pending == 1
    assert stats.in_progress == 1
    assert stats.cancelled == 1


def test_reopen_queue(environment):
    _, _, _, repository, queue = environment

    task = queue.add("dummy-account", 80)

    reopened = PersistentRotationQueue(
        repository
    )

    assert reopened.get(task.id) == task


def test_restart_persistence(environment, rotation_owner):

    vault, path, journal, repository, queue = environment

    create_test_account(
        environment,
        "dummy-account",
    )

    task = queue.add("dummy-account", 100)

    lifecycle = build_protected_lifecycle(
        journal,
        repository,
        task,
    )

    lease = rotation_owner.start(lifecycle, task.id)

    updated = lifecycle.stage_replacement(
        task.id,
        REPLACEMENT,
        lease=lease,
    )

    rotation_owner.close()
    vault.lock()

    reopened = Vault(path)

    assert reopened.unlock(MASTER)

    try:

        journal = RecoveryJournal(
            reopened,
            path,
        )

        repository = RotationRepository(journal)

        restored = PersistentRotationQueue(repository)

        assert restored.get(task.id) == updated
        assert journal.count() == 1

    finally:

        reopened.lock()


def test_locked_vault_blocks_queue(environment):
    vault, _, _, _, queue = environment

    vault.lock()

    with pytest.raises(RecoveryJournalError):
        queue.list_tasks()


def test_recovery_blocks_duplicate(environment):
    _, _, journal, _, queue = environment

    journal.stage(
        "previous-task",
        "dummy-account",
        REPLACEMENT,
    )

    with pytest.raises(RotationRepositoryError):
        queue.add("dummy-account", 100)


def test_lifecycle_staging(environment, rotation_owner):
    _, _, journal, _, queue = environment

    create_test_account(environment, "dummy-account")

    task = queue.add("dummy-account", 100)

    lifecycle = build_protected_lifecycle(journal, environment[3], task)

    lease = rotation_owner.start(lifecycle, task.id)

    lifecycle.stage_replacement(
        task.id,
        REPLACEMENT,
        lease=lease,
    )

    assert journal.count() == 1

    assert (
        queue.get(task.id).state
        == RotationState.GENERATED
    )


def test_lifecycle_recovery_state(environment, rotation_owner):
    _, _, journal, _, queue = environment

    create_test_account(environment, "dummy-account")

    task = queue.add("dummy-account", 100)

    lifecycle = build_protected_lifecycle(journal, environment[3], task)

    lease = rotation_owner.start(lifecycle, task.id)

    lifecycle.stage_replacement(
        task.id,
        REPLACEMENT,
        lease=lease,
    )

    lifecycle.prepare_website_change(task.id, lease=lease)

    assert (
        queue.get(task.id).state
        == RotationState.RECOVERY_REQUIRED
    )


def test_lifecycle_verification(environment, rotation_owner):
    _, _, journal, _, queue = environment

    create_test_account(environment, "dummy-account")

    task = queue.add("dummy-account", 100)

    lifecycle = build_protected_lifecycle(journal, environment[3], task)

    lease = rotation_owner.start(lifecycle, task.id)

    lifecycle.stage_replacement(
        task.id,
        REPLACEMENT,
        lease=lease,
    )

    lifecycle.prepare_website_change(task.id, lease=lease)
    lifecycle.confirm_website_changed(task.id, lease=lease)

    lifecycle.confirm_password_verified(
        task.id,
        lease=lease,
    )

    assert (
        queue.get(task.id).state
        == RotationState.VERIFIED
    )

    assert journal.count() == 1


def test_populate_from_report(environment):
    *_, queue = environment

    credential = Credential(
        name="Demo Account",
        url="https://example.invalid",
        username="dummy-user",
        password="password",
    )

    CredentialStore(environment[0]).add(credential)

    report = analyze_credentials([
        credential,
    ])

    added = queue.populate_from_report(report)

    assert len(added) == 1
    assert len(queue) == 1


def test_population_duplicate_prevention(
    environment,
):
    *_, queue = environment

    credential = Credential(
        name="Demo Account",
        url="https://example.invalid",
        username="dummy-user",
        password="password",
    )

    CredentialStore(environment[0]).add(credential)

    report = analyze_credentials([
        credential,
    ])

    first = queue.populate_from_report(report)
    second = queue.populate_from_report(report)

    assert len(first) == 1
    assert second == ()
    assert len(queue) == 1


def build_protected_lifecycle(journal, repository, task):

    versions = RotationVersionStore(
        journal,
        repository,
    )

    versions.initialize()
    versions.bind(task.id)

    return ProtectedRotation(
        journal,
        repository,
        versions,
    )



def create_test_account(environment, account_id):

    vault = environment[0]

    existing = CredentialStore(vault).get(account_id)

    if existing is not None:
        return existing

    credential = Credential(
        id=account_id,
        name="Dummy Rotation Account",
        url="https://example.invalid",
        username="dummy-user",
        password="Dummy-Original-Password!2026",
    )

    CredentialStore(vault).add(credential)

    return credential

