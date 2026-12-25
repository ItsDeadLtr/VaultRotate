import sqlite3

import pytest

from vaultrotate.core.models import Credential
from vaultrotate.core.rotation import RotationState
from vaultrotate.core.rotation_queue import RotationQueue
from vaultrotate.core.rotation_lifecycle import RotationLifecycle

from vaultrotate.core.rotation_completion import (
    RotationCompletion,
    RotationCompletionError,
)

from vaultrotate.storage.vault import Vault
from vaultrotate.storage.credentials import CredentialStore
from vaultrotate.storage.recovery_journal import RecoveryJournal
from vaultrotate.storage.rotation_commit import RotationCommitter


MASTER = "Dummy-Master-Password!2026"
ORIGINAL = "Dummy-Original-Password!2026"
REPLACEMENT = "Dummy-Replacement-Password!2026"


@pytest.fixture
def environment(tmp_path):
    path = tmp_path / "vault.db"

    vault = Vault(path)
    vault.create(MASTER)

    store = CredentialStore(vault)

    credential = Credential(
        name="Demo Account",
        url="https://example.invalid",
        username="dummy-user",
        password=ORIGINAL,
    )

    store.add(credential)

    journal = RecoveryJournal(vault, path)
    journal.initialize()

    queue = RotationQueue()

    task = queue.add(
        str(credential.id),
        100,
    )

    lifecycle = RotationLifecycle(
        queue,
        journal,
    )

    committer = RotationCommitter(journal)

    completion = RotationCompletion(
        queue,
        journal,
        committer,
    )

    yield (
        vault,
        path,
        store,
        credential,
        journal,
        queue,
        task,
        lifecycle,
        committer,
        completion,
    )

    vault.lock()


def verify(environment):
    (
        _, _, _, _, _, _, task,
        lifecycle, _, _,
    ) = environment

    lifecycle.stage_replacement(
        task.id,
        REPLACEMENT,
    )

    lifecycle.prepare_website_change(task.id)

    lifecycle.confirm_website_changed(task.id)

    return lifecycle.confirm_password_verified(
        task.id
    )


def test_finalize_rotation(environment):
    *_, completion = environment

    task = verify(environment)

    result = completion.finalize(task.id)

    assert result.state == RotationState.COMPLETED
    assert result.is_terminal


def test_finalize_updates_password(environment):
    (
        _, _, store, credential, _, _,
        _, _, _, completion,
    ) = environment

    task = verify(environment)

    completion.finalize(task.id)

    updated = store.get(str(credential.id))

    assert (
        updated.password.get_secret_value()
        == REPLACEMENT
    )


def test_finalize_removes_recovery(environment):
    (
        _, _, _, _, journal, _,
        _, _, _, completion,
    ) = environment

    task = verify(environment)

    completion.finalize(task.id)

    assert journal.count() == 0


def test_completed_task_is_idempotent(environment):
    *_, completion = environment

    task = verify(environment)

    first = completion.finalize(task.id)
    second = completion.finalize(task.id)

    assert first == second


def test_pending_task_rejected(environment):
    (
        _, _, _, _, _, _,
        task, _, _, completion,
    ) = environment

    with pytest.raises(RotationCompletionError):
        completion.finalize(task.id)


def test_missing_task_rejected(environment):
    *_, completion = environment

    with pytest.raises(RotationCompletionError):
        completion.finalize("missing-task")


def test_can_finalize_verified(environment):
    *_, completion = environment

    task = verify(environment)

    assert completion.can_finalize(task.id)


def test_cannot_finalize_pending(environment):
    (
        _, _, _, _, _, _,
        task, _, _, completion,
    ) = environment

    assert not completion.can_finalize(task.id)


def test_missing_recovery_blocks_finalization(
    environment,
):
    (
        _, path, _, _, _, _,
        _, _, _, completion,
    ) = environment

    task = verify(environment)

    with sqlite3.connect(path) as connection:
        connection.execute(
            "DELETE FROM recovery_journal"
        )

    assert not completion.can_finalize(task.id)

    with pytest.raises(RotationCompletionError):
        completion.finalize(task.id)


def test_failed_commit_preserves_recovery(
    environment,
    monkeypatch,
):
    (
        _, _, store, credential, journal, queue,
        _, _, committer, completion,
    ) = environment

    task = verify(environment)

    def failed_commit(*args, **kwargs):
        raise RuntimeError(
            "Simulated commit failure."
        )

    monkeypatch.setattr(
        committer,
        "commit",
        failed_commit,
    )

    with pytest.raises(RotationCompletionError):
        completion.finalize(task.id)

    assert journal.count() == 1

    assert (
        queue.get(task.id).state
        == RotationState.VERIFIED
    )

    original = store.get(str(credential.id))

    assert (
        original.password.get_secret_value()
        == ORIGINAL
    )


def test_retry_after_transaction_failure(environment):
    (
        _, path, store, credential, journal, queue,
        _, _, _, completion,
    ) = environment

    task = verify(environment)

    with sqlite3.connect(path) as connection:
        connection.execute(
            """
            CREATE TRIGGER block_rotation
            BEFORE UPDATE ON credentials
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Simulated failure'
                );
            END
            """
        )

    with pytest.raises(RotationCompletionError):
        completion.finalize(task.id)

    assert journal.count() == 1

    assert (
        queue.get(task.id).state
        == RotationState.VERIFIED
    )

    original = store.get(str(credential.id))

    assert (
        original.password.get_secret_value()
        == ORIGINAL
    )

    with sqlite3.connect(path) as connection:
        connection.execute(
            "DROP TRIGGER block_rotation"
        )

    result = completion.finalize(task.id)

    assert result.state == RotationState.COMPLETED
    assert journal.count() == 0

    updated = store.get(str(credential.id))

    assert (
        updated.password.get_secret_value()
        == REPLACEMENT
    )


def test_complete_saved_task(environment):
    (
        _, _, _, _, _, queue,
        _, _, committer, completion,
    ) = environment

    task = verify(environment)

    committer.commit(task)

    queue.advance(
        task.id,
        RotationState.SAVED,
    )

    result = completion.complete_saved(task.id)

    assert result.state == RotationState.COMPLETED


def test_unresolved_recovery_blocks_completion(
    environment,
):
    (
        _, _, _, _, journal, queue,
        _, _, _, completion,
    ) = environment

    task = verify(environment)

    queue.advance(
        task.id,
        RotationState.SAVED,
    )

    with pytest.raises(RotationCompletionError):
        completion.complete_saved(task.id)

    assert journal.count() == 1


def test_queue_statistics_after_completion(environment):
    (
        _, _, _, _, _, queue,
        _, _, _, completion,
    ) = environment

    task = verify(environment)

    completion.finalize(task.id)

    stats = queue.statistics()

    assert stats.completed == 1
    assert stats.in_progress == 0
    assert stats.recovery_required == 0


def test_completed_account_has_no_active_task(
    environment,
):
    (
        _, _, _, _, _, queue,
        _, _, _, completion,
    ) = environment

    task = verify(environment)

    completion.finalize(task.id)

    assert (
        queue.active_for_account(task.account_id)
        is None
    )
