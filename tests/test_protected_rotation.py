import sqlite3

import pytest

from vaultrotate.core.models import Credential
from vaultrotate.core.rotation import RotationState

from vaultrotate.core.persistent_rotation_queue import (
    PersistentRotationQueue,
)

from vaultrotate.core.protected_rotation import (
    ProtectedRotation,
    ProtectedRotationError,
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

from vaultrotate.storage.rotation_version import (
    RotationVersionStore,
    RotationVersionError,
)

from vaultrotate.storage.credential_version import (
    CredentialVersionError,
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
    )

    store.add(credential)

    journal = RecoveryJournal(vault, path)
    journal.initialize()

    repository = RotationRepository(journal)
    repository.initialize()

    queue = PersistentRotationQueue(repository)

    task = queue.add(credential.id, 100)

    versions = RotationVersionStore(
        journal,
        repository,
    )

    versions.initialize()

    protected = ProtectedRotation(
        journal,
        repository,
        versions,
    )

    committer = PersistentRotationCommitter(
        journal,
        repository,
        versions,
    )

    yield (
        vault,
        path,
        store,
        credential,
        journal,
        queue,
        task,
        versions,
        protected,
        committer,
    )

    vault.lock()


def stage(environment):

    task = environment[6]
    versions = environment[7]
    protected = environment[8]

    versions.bind(task.id)

    return protected.stage_replacement(
        task.id,
        REPLACEMENT,
    )


def prepare(environment):

    stage(environment)

    task = environment[6]
    protected = environment[8]

    return protected.prepare_website_change(
        task.id
    )


def verify(environment):

    prepare(environment)

    task = environment[6]
    protected = environment[8]

    protected.confirm_website_changed(task.id)

    return protected.confirm_password_verified(
        task.id
    )


def modify_ciphertext(environment):

    path = environment[1]
    task = environment[6]

    with sqlite3.connect(path) as connection:

        connection.execute(
            """
            UPDATE credentials
            SET encrypted_data = ?
            WHERE id = ?
            """,
            (b"x" * 64, task.account_id),
        )


def test_complete_protected_rotation(environment):

    task = verify(environment)

    result = environment[9].finalize(
        task.id
    )

    assert result.state == RotationState.COMPLETED

    updated = environment[2].get(
        task.account_id
    )

    assert (
        updated.password.get_secret_value()
        == REPLACEMENT
    )

    assert environment[4].count() == 0


def test_missing_binding_blocks_staging(environment):

    task = environment[6]
    protected = environment[8]

    with pytest.raises(RotationVersionError):

        protected.stage_replacement(
            task.id,
            REPLACEMENT,
        )

    assert environment[4].count() == 0


def test_stale_version_blocks_staging(environment):

    task = environment[6]
    versions = environment[7]
    protected = environment[8]

    versions.bind(task.id)

    modify_ciphertext(environment)

    with pytest.raises(CredentialVersionError):

        protected.stage_replacement(
            task.id,
            REPLACEMENT,
        )

    assert environment[4].count() == 0

    assert (
        environment[5].get(task.id).state
        == RotationState.PENDING
    )


def test_stale_version_blocks_preparation(environment):

    stage(environment)

    modify_ciphertext(environment)

    task = environment[6]

    with pytest.raises(CredentialVersionError):

        environment[8].prepare_website_change(
            task.id
        )

    assert environment[4].count() == 1

    assert (
        environment[5].get(task.id).state
        == RotationState.GENERATED
    )


def test_stale_version_blocks_confirmation(environment):

    prepare(environment)

    modify_ciphertext(environment)

    task = environment[6]

    with pytest.raises(CredentialVersionError):

        environment[8].confirm_website_changed(
            task.id
        )

    assert environment[4].count() == 1

    assert (
        environment[5].get(task.id).state
        == RotationState.RECOVERY_REQUIRED
    )


def test_stale_version_blocks_verification(environment):

    prepare(environment)

    task = environment[6]
    protected = environment[8]

    protected.confirm_website_changed(
        task.id
    )

    modify_ciphertext(environment)

    with pytest.raises(CredentialVersionError):

        protected.confirm_password_verified(
            task.id
        )

    assert environment[4].count() == 1


def test_stale_version_blocks_finalization(environment):

    task = verify(environment)

    modify_ciphertext(environment)

    with pytest.raises(CredentialVersionError):

        environment[9].finalize(task.id)

    assert environment[4].count() == 1

    assert (
        environment[5].get(task.id).state
        == RotationState.VERIFIED
    )


def test_missing_binding_blocks_finalization(environment):

    task = verify(environment)

    with sqlite3.connect(environment[1]) as connection:

        connection.execute(
            """
            DELETE FROM rotation_versions
            WHERE task_id = ?
            """,
            (task.id,),
        )

    with pytest.raises(RotationVersionError):

        environment[9].finalize(task.id)

    assert environment[4].count() == 1


def test_tampered_binding_blocks_preparation(environment):

    stage(environment)

    task = environment[6]

    with sqlite3.connect(environment[1]) as connection:

        connection.execute(
            """
            UPDATE rotation_versions
            SET authentication_tag = ?
            WHERE task_id = ?
            """,
            (b"invalid", task.id),
        )

    with pytest.raises(RotationVersionError):

        environment[8].prepare_website_change(
            task.id
        )

    assert environment[4].count() == 1


def test_atomic_staging_rollback(environment):

    task = environment[6]
    environment[7].bind(task.id)

    with sqlite3.connect(environment[1]) as connection:

        connection.execute(
            """
            CREATE TRIGGER block_stage_transition
            BEFORE UPDATE ON rotation_tasks
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Simulated transition failure'
                );
            END
            """
        )

    with pytest.raises(sqlite3.DatabaseError):

        environment[8].stage_replacement(
            task.id,
            REPLACEMENT,
        )

    assert environment[4].count() == 0

    assert (
        environment[5].get(task.id).state
        == RotationState.PENDING
    )


def test_preparation_failure_preserves_record(environment):

    stage(environment)

    task = environment[6]

    with sqlite3.connect(environment[1]) as connection:

        connection.execute(
            """
            CREATE TRIGGER block_prepare_transition
            BEFORE UPDATE ON rotation_tasks
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Simulated transition failure'
                );
            END
            """
        )

    with pytest.raises(sqlite3.DatabaseError):

        environment[8].prepare_website_change(
            task.id
        )

    assert environment[4].count() == 1

    assert (
        environment[5].get(task.id).state
        == RotationState.GENERATED
    )


def test_duplicate_staging_rejected(environment):

    stage(environment)

    task = environment[6]

    with pytest.raises(ProtectedRotationError):

        environment[8].stage_replacement(
            task.id,
            REPLACEMENT,
        )

    assert environment[4].count() == 1


def test_unprepared_change_rejected(environment):

    stage(environment)

    task = environment[6]

    with pytest.raises(ProtectedRotationError):

        environment[8].confirm_website_changed(
            task.id
        )


def test_preparation_returns_correct_password(environment):

    password = prepare(environment)

    assert password.get_secret_value() == REPLACEMENT

    assert REPLACEMENT not in repr(password)


def test_preparation_persists_recovery_state(environment):

    prepare(environment)

    task = environment[6]

    assert (
        environment[5].get(task.id).state
        == RotationState.RECOVERY_REQUIRED
    )


def test_locked_vault_blocks_preparation(environment):

    stage(environment)

    task = environment[6]

    environment[0].lock()

    with pytest.raises(RecoveryJournalError):

        environment[8].prepare_website_change(
            task.id
        )


def test_original_preserved_before_commit(environment):

    task = verify(environment)

    original = environment[2].get(
        task.account_id
    )

    assert (
        original.password.get_secret_value()
        == ORIGINAL
    )


def test_finalization_is_idempotent(environment):

    task = verify(environment)

    first = environment[9].finalize(task.id)
    second = environment[9].finalize(task.id)

    assert first == second
