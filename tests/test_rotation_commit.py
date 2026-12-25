import sqlite3

import pytest

from vaultrotate.core.models import Credential
from vaultrotate.core.rotation import RotationState
from vaultrotate.core.rotation_queue import RotationQueue
from vaultrotate.core.rotation_lifecycle import RotationLifecycle

from vaultrotate.storage.vault import Vault
from vaultrotate.storage.credentials import CredentialStore

from vaultrotate.storage.recovery_journal import (
    RecoveryJournal,
    RecoveryJournalError,
)

from vaultrotate.storage.rotation_commit import (
    RotationCommitter,
    RotationCommitError,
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
    )

    vault.lock()


def verify(environment):
    (
        _, _, _, _, _, _, task,
        lifecycle, _,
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


def test_commit_replacement(environment):
    _, _, store, credential, _, _, _, _, committer = (
        environment
    )

    task = verify(environment)

    committer.commit(task)

    updated = store.get(str(credential.id))

    assert (
        updated.password.get_secret_value()
        == REPLACEMENT
    )


def test_recovery_removed_after_commit(environment):
    _, _, _, _, journal, _, _, _, committer = (
        environment
    )

    task = verify(environment)

    committer.commit(task)

    assert journal.count() == 0


def test_account_metadata_preserved(environment):
    _, _, store, credential, _, _, _, _, committer = (
        environment
    )

    task = verify(environment)

    committer.commit(task)

    updated = store.get(str(credential.id))

    assert updated.id == credential.id
    assert updated.name == credential.name
    assert updated.url == credential.url
    assert updated.username == credential.username
    assert updated.notes == credential.notes
    assert updated.created_at == credential.created_at


def test_pending_task_rejected(environment):
    _, _, _, _, _, _, task, _, committer = (
        environment
    )

    with pytest.raises(RotationCommitError):
        committer.commit(task)


def test_generated_task_rejected(environment):
    _, _, _, _, _, _, task, lifecycle, committer = (
        environment
    )

    generated = lifecycle.stage_replacement(
        task.id,
        REPLACEMENT,
    )

    with pytest.raises(RotationCommitError):
        committer.commit(generated)


def test_missing_recovery_rejected(environment):
    _, path, _, _, _, _, _, _, committer = (
        environment
    )

    task = verify(environment)

    with sqlite3.connect(path) as connection:
        connection.execute(
            "DELETE FROM recovery_journal"
        )

    with pytest.raises(RotationCommitError):
        committer.commit(task)


def test_locked_vault_rejected(environment):
    vault, _, _, _, _, _, _, _, committer = (
        environment
    )

    task = verify(environment)

    vault.lock()

    with pytest.raises(RecoveryJournalError):
        committer.commit(task)


def test_missing_credential_preserves_recovery(
    environment,
):
    _, path, _, credential, journal, _, _, _, committer = (
        environment
    )

    task = verify(environment)

    with sqlite3.connect(path) as connection:
        connection.execute(
            "DELETE FROM credentials WHERE id = ?",
            (str(credential.id),),
        )

    with pytest.raises(RotationCommitError):
        committer.commit(task)

    assert journal.count() == 1


def test_update_failure_rolls_back(environment):
    _, path, store, credential, journal, _, _, _, committer = (
        environment
    )

    task = verify(environment)

    with sqlite3.connect(path) as connection:
        connection.execute(
            """
            CREATE TRIGGER block_credential_update
            BEFORE UPDATE ON credentials
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Simulated update failure'
                );
            END
            """
        )

    with pytest.raises(sqlite3.DatabaseError):
        committer.commit(task)

    original = store.get(str(credential.id))

    assert (
        original.password.get_secret_value()
        == ORIGINAL
    )

    assert journal.count() == 1


def test_delete_failure_rolls_back(environment):
    _, path, store, credential, journal, _, _, _, committer = (
        environment
    )

    task = verify(environment)

    with sqlite3.connect(path) as connection:
        connection.execute(
            """
            CREATE TRIGGER block_recovery_delete
            BEFORE DELETE ON recovery_journal
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Simulated deletion failure'
                );
            END
            """
        )

    with pytest.raises(sqlite3.DatabaseError):
        committer.commit(task)

    original = store.get(str(credential.id))

    assert (
        original.password.get_secret_value()
        == ORIGINAL
    )

    assert journal.count() == 1


def test_commit_survives_reopening(environment):
    vault, path, _, credential, _, _, _, _, committer = (
        environment
    )

    task = verify(environment)

    committer.commit(task)

    vault.lock()

    reopened = Vault(path)
    reopened.unlock(MASTER)

    try:
        updated = CredentialStore(reopened).get(
            str(credential.id)
        )

        assert (
            updated.password.get_secret_value()
            == REPLACEMENT
        )

        journal = RecoveryJournal(reopened, path)

        assert journal.count() == 0

    finally:
        reopened.lock()


def test_password_not_stored_as_plaintext(environment):
    _, path, _, _, _, _, _, _, committer = (
        environment
    )

    task = verify(environment)

    committer.commit(task)

    assert REPLACEMENT.encode() not in path.read_bytes()


def test_duplicate_commit_rejected(environment):
    _, _, _, _, _, _, _, _, committer = (
        environment
    )

    task = verify(environment)

    committer.commit(task)

    with pytest.raises(RotationCommitError):
        committer.commit(task)
