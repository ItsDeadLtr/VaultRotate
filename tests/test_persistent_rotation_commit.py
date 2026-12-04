from owned_rotation_helpers import owned_rotation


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

from vaultrotate.storage.rotation_commit import (
    RotationCommitError,
)

from vaultrotate.storage.persistent_rotation_commit import (
    PersistentRotationCommitter,
)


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
        notes="Dummy account notes",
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

    committer = PersistentRotationCommitter(journal, repository, RotationVersionStore(journal, repository))

    with owned_rotation(
        lifecycle,
        task.id,
    ) as (lease, claim, claims):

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
            committer,
            lease,
            claim,
            claims,
        )

    vault.lock()


def verify(environment):

    task = environment[7]
    lifecycle = environment[8]
    lease = environment[10]

    lifecycle.stage_replacement(
        task.id,
        REPLACEMENT,
        lease=lease,
    )

    lifecycle.prepare_website_change(
        task.id,
        lease=lease,
    )

    lifecycle.confirm_website_changed(
        task.id,
        lease=lease,
    )

    return lifecycle.confirm_password_verified(
        task.id,
        lease=lease,
    )


def assert_rolled_back(environment):

    assert environment[12].inspect() == environment[11]
    store = environment[2]
    credential = environment[3]
    journal = environment[4]
    queue = environment[6]
    task = environment[7]

    original = store.get(str(credential.id))

    assert (
        original.password.get_secret_value()
        == ORIGINAL
    )

    assert journal.count() == 1

    recovery = journal.get(task.id)

    assert (
        recovery.replacement_password.get_secret_value()
        == REPLACEMENT
    )

    assert (
        queue.get(task.id).state
        == RotationState.VERIFIED
    )


def test_finalize(environment):
    committer = environment[9]

    task = verify(environment)

    result = committer.finalize(task.id, lease=environment[10])

    assert result.state == RotationState.COMPLETED


def test_password_updated(environment):
    store = environment[2]
    credential = environment[3]
    committer = environment[9]

    task = verify(environment)

    committer.finalize(task.id, lease=environment[10])

    updated = store.get(str(credential.id))

    assert (
        updated.password.get_secret_value()
        == REPLACEMENT
    )


def test_recovery_removed(environment):
    journal = environment[4]
    committer = environment[9]

    task = verify(environment)

    committer.finalize(task.id, lease=environment[10])

    assert journal.count() == 0


def test_completed_state_persisted(environment):
    repository = environment[5]
    committer = environment[9]

    task = verify(environment)

    committer.finalize(task.id, lease=environment[10])

    assert (
        repository.get(task.id).state
        == RotationState.COMPLETED
    )


def test_metadata_preserved(environment):
    store = environment[2]
    credential = environment[3]
    committer = environment[9]

    task = verify(environment)

    committer.finalize(task.id, lease=environment[10])

    updated = store.get(str(credential.id))

    assert updated.id == credential.id
    assert updated.name == credential.name
    assert updated.url == credential.url
    assert updated.username == credential.username
    assert updated.notes == credential.notes
    assert updated.created_at == credential.created_at


def test_pending_task_rejected(environment):
    task = environment[7]
    committer = environment[9]

    with pytest.raises(RotationCommitError):
        committer.finalize(task.id, lease=environment[10])


def test_missing_task_rejected(environment):
    committer = environment[9]

    with pytest.raises(RotationCommitError):
        committer.finalize("missing-task", lease=environment[10])


def test_locked_vault_rejected(environment):
    vault = environment[0]
    committer = environment[9]

    task = verify(environment)

    vault.lock()

    with pytest.raises(RotationCommitError):
        committer.finalize(task.id, lease=environment[10])


def test_missing_recovery_rejected(environment):
    path = environment[1]
    committer = environment[9]

    task = verify(environment)

    with sqlite3.connect(path) as connection:
        connection.execute(
            "DELETE FROM recovery_journal"
        )

    with pytest.raises(RotationCommitError):
        committer.finalize(task.id, lease=environment[10])


@pytest.mark.parametrize(
    "operation,table",
    [
        ("UPDATE", "credentials"),
        ("DELETE", "recovery_journal"),
        ("UPDATE", "rotation_tasks"),
    ],
)
def test_transaction_failure(
    environment,
    operation,
    table,
):
    path = environment[1]
    committer = environment[9]

    task = verify(environment)

    with sqlite3.connect(path) as connection:
        connection.execute(
            f"""
            CREATE TRIGGER block_operation
            BEFORE {operation} ON {table}
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Simulated transaction failure'
                );
            END
            """
        )

    with pytest.raises(RotationCommitError):
        committer.finalize(task.id, lease=environment[10])

    assert_rolled_back(environment)


def test_retry_after_failure(environment):
    path = environment[1]
    committer = environment[9]

    task = verify(environment)

    with sqlite3.connect(path) as connection:
        connection.execute(
            """
            CREATE TRIGGER block_completion
            BEFORE UPDATE ON rotation_tasks
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Simulated completion failure'
                );
            END
            """
        )

    with pytest.raises(RotationCommitError):
        committer.finalize(task.id, lease=environment[10])

    assert_rolled_back(environment)

    with sqlite3.connect(path) as connection:
        connection.execute(
            "DROP TRIGGER block_completion"
        )

    result = committer.finalize(task.id, lease=environment[10])

    assert result.state == RotationState.COMPLETED


def test_idempotent_finalization(environment):

    committer = environment[9]
    lease = environment[10]
    claims = environment[12]

    task = verify(environment)

    first = committer.finalize(
        task.id,
        lease=lease,
    )

    assert first.state == RotationState.COMPLETED

    assert claims.inspect() is None

    with environment[4]._connection() as connection:

        before = tuple(connection.iterdump())

    with pytest.raises(RotationCommitError):

        committer.finalize(
            task.id,
            lease=lease,
        )

    with environment[4]._connection() as connection:

        after = tuple(connection.iterdump())

    assert before == after

    assert environment[6].get(task.id) == first

    assert environment[4].count() == 0


def test_completed_state_survives_restart(environment):
    vault = environment[0]
    path = environment[1]
    credential = environment[3]
    committer = environment[9]

    task = verify(environment)

    committer.finalize(task.id, lease=environment[10])

    vault.lock()

    reopened = Vault(path)
    reopened.unlock(MASTER)

    try:
        journal = RecoveryJournal(reopened, path)

        repository = RotationRepository(journal)

        restored = repository.get(task.id)

        assert restored.state == RotationState.COMPLETED
        assert journal.count() == 0

        updated = CredentialStore(reopened).get(
            str(credential.id)
        )

        assert (
            updated.password.get_secret_value()
            == REPLACEMENT
        )

    finally:
        reopened.lock()


def test_password_not_plaintext(environment):
    path = environment[1]
    committer = environment[9]

    task = verify(environment)

    committer.finalize(task.id, lease=environment[10])

    assert REPLACEMENT.encode() not in path.read_bytes()


def test_queue_statistics(environment):
    queue = environment[6]
    committer = environment[9]

    task = verify(environment)

    committer.finalize(task.id, lease=environment[10])

    stats = queue.statistics()

    assert stats.completed == 1
    assert stats.in_progress == 0
    assert stats.recovery_required == 0


def test_missing_credential_preserves_recovery(
    environment,
):
    path = environment[1]
    credential = environment[3]
    journal = environment[4]
    queue = environment[6]
    committer = environment[9]

    task = verify(environment)

    with sqlite3.connect(path) as connection:
        connection.execute(
            "DELETE FROM credentials WHERE id = ?",
            (str(credential.id),),
        )

    with pytest.raises(RotationCommitError):
        committer.finalize(task.id, lease=environment[10])

    assert journal.count() == 1

    assert (
        queue.get(task.id).state
        == RotationState.VERIFIED
    )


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

