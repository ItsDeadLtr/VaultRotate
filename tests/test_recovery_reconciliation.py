from owned_rotation_helpers import rotation_owner


from vaultrotate.core.protected_rotation import ProtectedRotation
from vaultrotate.storage.rotation_version import RotationVersionStore

import sqlite3

import pytest

from vaultrotate.core.models import Credential
from vaultrotate.core.rotation import RotationState

from vaultrotate.core.persistent_rotation_queue import (
    PersistentRotationQueue,
)

from vaultrotate.core.rotation_lifecycle import (
    RotationLifecycle,
)

from vaultrotate.storage.vault import Vault
from vaultrotate.storage.credentials import CredentialStore

from vaultrotate.storage.recovery_journal import (
    RecoveryJournal,
    RecoveryJournalError,
)

from vaultrotate.storage.rotation_repository import (
    RotationRepository,
)

from vaultrotate.storage.persistent_rotation_commit import (
    PersistentRotationCommitter,
)

from vaultrotate.storage.recovery_reconciliation import (
    RecoveryIssueType,
    RecoveryReconciler,
)


MASTER = "Dummy-Master-Password!2026"
ORIGINAL = "Dummy-Original-Password!2026"
REPLACEMENT = "Dummy-Replacement-Password!2026"


@pytest.fixture
def environment(tmp_path, rotation_owner):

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

    repository = RotationRepository(journal)
    repository.initialize()

    queue = PersistentRotationQueue(repository)

    task = queue.add(
        str(credential.id),
        100,
    )

    lifecycle = build_protected_lifecycle(journal, repository, task)

    reconciler = RecoveryReconciler(
        journal,
        repository,
    )

    yield (
        vault,
        path,
        store,
        credential,
        journal,
        repository,
        queue,
        task,
        lifecycle,
        reconciler,
        rotation_owner,
    )

    vault.lock()


def issue_types(report):
    return {
        issue.issue_type
        for issue in report.issues
    }


def stage(environment):
    task = environment[7]
    lifecycle = environment[8]

    environment[10].start(lifecycle, task.id)

    return lifecycle.stage_replacement(
        task.id,
        REPLACEMENT,
        lease=environment[10].lease,
    )


def prepare(environment):
    stage(environment)

    task = environment[7]
    lifecycle = environment[8]

    lifecycle.prepare_website_change(task.id, lease=environment[10].lease)


def verify(environment):
    prepare(environment)

    task = environment[7]
    lifecycle = environment[8]

    lifecycle.confirm_website_changed(task.id, lease=environment[10].lease)

    lifecycle.confirm_password_verified(task.id, lease=environment[10].lease)


def test_pending_task_is_consistent(environment):

    reconciler = environment[9]

    report = reconciler.inspect()

    assert report.total_tasks == 1
    assert report.total_recovery_records == 0
    assert not report.requires_attention


def test_staged_replacement_detected(environment):

    stage(environment)

    report = environment[9].inspect()

    assert (
        RecoveryIssueType.STAGED_REPLACEMENT
        in issue_types(report)
    )


def test_interrupted_rotation_detected(environment):

    prepare(environment)

    report = environment[9].inspect()

    assert (
        RecoveryIssueType.INTERRUPTED_ROTATION
        in issue_types(report)
    )


def test_verification_required(environment):

    prepare(environment)

    task = environment[7]
    lifecycle = environment[8]

    lifecycle.confirm_website_changed(task.id, lease=environment[10].lease)

    report = environment[9].inspect()

    assert (
        RecoveryIssueType.VERIFICATION_REQUIRED
        in issue_types(report)
    )


def test_commit_required(environment):

    verify(environment)

    report = environment[9].inspect()

    assert (
        RecoveryIssueType.COMMIT_REQUIRED
        in issue_types(report)
    )


def test_missing_recovery_detected(environment):

    task = environment[7]
    queue = environment[6]

    stage(environment)

    with sqlite3.connect(environment[1]) as connection:

        connection.execute(
            "DELETE FROM recovery_journal WHERE task_id = ?",
            (task.id,),
        )

    report = environment[9].inspect()

    assert (
        RecoveryIssueType.MISSING_RECOVERY
        in issue_types(report)
    )


def test_missing_credential_detected(environment):

    path = environment[1]
    task = environment[7]

    with sqlite3.connect(path) as connection:
        connection.execute(
            "DELETE FROM credentials WHERE id = ?",
            (task.account_id,),
        )

    report = environment[9].inspect()

    assert (
        RecoveryIssueType.MISSING_CREDENTIAL
        in issue_types(report)
    )


def test_orphaned_recovery_detected(environment):

    journal = environment[4]

    journal.stage(
        "orphaned-task",
        "orphaned-account",
        REPLACEMENT,
    )

    report = environment[9].inspect()

    assert (
        RecoveryIssueType.ORPHANED_RECOVERY
        in issue_types(report)
    )


def test_corrupted_recovery_detected(environment):

    stage(environment)

    path = environment[1]

    with sqlite3.connect(path) as connection:
        connection.execute(
            "UPDATE recovery_journal SET encrypted_data = ?",
            (b"invalid",),
        )

    report = environment[9].inspect()

    assert (
        RecoveryIssueType.CORRUPTED_RECOVERY
        in issue_types(report)
    )


def test_pending_with_recovery_detected(environment):

    journal = environment[4]
    task = environment[7]

    journal.stage(
        task.id,
        task.account_id,
        REPLACEMENT,
    )

    report = environment[9].inspect()

    assert (
        RecoveryIssueType.INCONSISTENT_STATE
        in issue_types(report)
    )


def test_identity_mismatch_detected(environment):

    journal = environment[4]
    task = environment[7]

    journal.stage(
        task.id,
        "different-account",
        REPLACEMENT,
    )

    report = environment[9].inspect()

    assert (
        RecoveryIssueType.IDENTITY_MISMATCH
        in issue_types(report)
    )

    assert task.account_id in report.blocked_account_ids
    assert "different-account" in report.blocked_account_ids


def test_completed_rotation_consistent(environment):

    verify(environment)

    journal = environment[4]
    repository = environment[5]
    task = environment[7]

    committer = PersistentRotationCommitter(journal, repository, RotationVersionStore(journal, repository))

    committer.finalize(task.id, lease=environment[10].lease)

    report = environment[9].inspect()

    assert not report.requires_attention
    assert report.total_recovery_records == 0


def test_terminal_task_with_recovery(environment):

    stage(environment)

    queue = environment[6]
    task = environment[7]

    # Deliberately simulate an inconsistent persisted state.
    with sqlite3.connect(environment[1]) as connection:

        connection.execute(
            "UPDATE rotation_tasks SET state = ? WHERE id = ?",
            (RotationState.CANCELLED.value, task.id),
        )

    report = environment[9].inspect()

    assert (
        RecoveryIssueType.INCONSISTENT_STATE
        in issue_types(report)
    )


def test_locked_vault_rejected(environment):

    vault = environment[0]
    reconciler = environment[9]

    vault.lock()

    with pytest.raises(RecoveryJournalError):
        reconciler.inspect()


def test_inspection_preserves_recovery(environment):

    prepare(environment)

    journal = environment[4]
    task = environment[7]
    reconciler = environment[9]

    reconciler.inspect()

    assert journal.count() == 1

    record = journal.get(task.id)

    assert (
        record.replacement_password.get_secret_value()
        == REPLACEMENT
    )


def test_inspection_preserves_original_password(
    environment,
):

    prepare(environment)

    store = environment[2]
    task = environment[7]

    environment[9].inspect()

    original = store.get(task.account_id)

    assert (
        original.password.get_secret_value()
        == ORIGINAL
    )


def test_inspection_preserves_task_state(environment):

    prepare(environment)

    queue = environment[6]
    task = environment[7]

    before = queue.get(task.id)

    environment[9].inspect()

    assert queue.get(task.id) == before


def test_report_excludes_passwords(environment):

    prepare(environment)

    report = environment[9].inspect()

    assert ORIGINAL not in repr(report)
    assert REPLACEMENT not in repr(report)


def test_affected_account_count(environment):

    prepare(environment)

    path = environment[1]
    task = environment[7]

    with sqlite3.connect(path) as connection:
        connection.execute(
            "DELETE FROM credentials WHERE id = ?",
            (task.account_id,),
        )

    report = environment[9].inspect()

    assert report.issue_count == 2
    assert report.affected_accounts == 1


def test_restart_reconciliation(environment):

    prepare(environment)

    vault = environment[0]
    path = environment[1]

    environment[10].close()
    vault.lock()

    reopened = Vault(path)
    reopened.unlock(MASTER)

    try:
        journal = RecoveryJournal(reopened, path)

        repository = RotationRepository(journal)

        reconciler = RecoveryReconciler(
            journal,
            repository,
        )

        report = reconciler.inspect()

        assert (
            RecoveryIssueType.INTERRUPTED_ROTATION
            in issue_types(report)
        )

    finally:
        reopened.lock()


def test_repeat_inspection_is_consistent(environment):

    prepare(environment)

    reconciler = environment[9]

    first = reconciler.inspect()
    second = reconciler.inspect()

    assert first == second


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

