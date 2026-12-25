from owned_rotation_helpers import rotation_owner

from vaultrotate.core.protected_rotation import ProtectedRotation

import sqlite3

import pytest

from vaultrotate.core.models import Credential
from vaultrotate.core.rotation import RotationState

from vaultrotate.core.persistent_rotation_queue import (
    PersistentRotationQueue,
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

from vaultrotate.storage.credential_version import (
    CredentialVersionError,
    VersionStatus,
)

from vaultrotate.storage.rotation_version import (
    RotationVersionStore,
    RotationVersionError,
)


MASTER = "Dummy-Master-Password!2026"
ORIGINAL = "Dummy-Original-Password!2026"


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

    task = queue.add(
        credential.id,
        100,
    )

    versions = RotationVersionStore(
        journal,
        repository,
    )

    versions.initialize()

    yield (
        vault,
        path,
        credential,
        journal,
        repository,
        queue,
        task,
        versions,
    )

    vault.lock()


def test_missing_binding(environment):

    task = environment[6]
    versions = environment[7]

    assert versions.get(task.id) is None


def test_create_binding(environment):

    task = environment[6]
    versions = environment[7]

    binding = versions.bind(task.id)

    assert binding.task_id == task.id
    assert binding.account_id == task.account_id
    assert len(binding.fingerprint) == 64


def test_retrieve_binding(environment):

    task = environment[6]
    versions = environment[7]

    binding = versions.bind(task.id)

    assert versions.get(task.id) == binding


def test_repeat_binding(environment):

    task = environment[6]
    versions = environment[7]

    first = versions.bind(task.id)
    second = versions.bind(task.id)

    assert first == second


def test_current_version_matches(environment):

    task = environment[6]
    versions = environment[7]

    versions.bind(task.id)

    assert (
        versions.compare(task.id).status
        == VersionStatus.MATCH
    )


def test_missing_task_rejected(environment):

    versions = environment[7]

    with pytest.raises(RotationVersionError):
        versions.bind("missing-task")


def test_non_pending_task_rejected(environment, rotation_owner):

    journal = environment[3]
    repository = environment[4]
    task = environment[6]
    versions = environment[7]

    versions.bind(task.id)

    lifecycle = ProtectedRotation(
        journal,
        repository,
        versions,
    )

    lease = rotation_owner.start(lifecycle, task.id)

    lifecycle.stage_replacement(
        task.id,
        "Dummy-Replacement-Password!2026",
        lease=lease,
    )

    assert repository.get(task.id).state == RotationState.GENERATED

    with pytest.raises(RotationVersionError):

        versions.bind(task.id)


def test_missing_credential_rejected(environment):

    path = environment[1]
    task = environment[6]
    versions = environment[7]

    with sqlite3.connect(path) as connection:
        connection.execute(
            "DELETE FROM credentials WHERE id = ?",
            (task.account_id,),
        )

    with pytest.raises(CredentialVersionError):
        versions.bind(task.id)


def test_missing_version_comparison(environment):

    task = environment[6]
    versions = environment[7]

    with pytest.raises(RotationVersionError):
        versions.compare(task.id)


def test_stale_credential_detected(environment):

    path = environment[1]
    task = environment[6]
    versions = environment[7]

    versions.bind(task.id)

    with sqlite3.connect(path) as connection:
        connection.execute(
            """
            UPDATE credentials
            SET encrypted_data = ?
            WHERE id = ?
            """,
            (b"x" * 64, task.account_id),
        )

    assert (
        versions.compare(task.id).status
        == VersionStatus.CHANGED
    )


def test_stale_binding_cannot_be_replaced(environment):

    path = environment[1]
    task = environment[6]
    versions = environment[7]

    original = versions.bind(task.id)

    with sqlite3.connect(path) as connection:
        connection.execute(
            """
            UPDATE credentials
            SET encrypted_data = ?
            WHERE id = ?
            """,
            (b"x" * 64, task.account_id),
        )

    with pytest.raises(CredentialVersionError):
        versions.bind(task.id)

    assert versions.get(task.id) == original


@pytest.mark.parametrize(
    "column,value",
    [
        ("fingerprint", "0" * 64),
        ("account_id", "different-account"),
        ("authentication_tag", b"invalid"),
    ],
)
def test_tampered_binding_rejected(
    environment,
    column,
    value,
):

    path = environment[1]
    task = environment[6]
    versions = environment[7]

    versions.bind(task.id)

    with sqlite3.connect(path) as connection:

        connection.execute(
            f"""
            UPDATE rotation_versions
            SET {column} = ?
            WHERE task_id = ?
            """,
            (value, task.id),
        )

    with pytest.raises(RotationVersionError):
        versions.get(task.id)


def test_locked_vault_blocks_binding(environment):

    vault = environment[0]
    task = environment[6]
    versions = environment[7]

    vault.lock()

    with pytest.raises(RecoveryJournalError):
        versions.bind(task.id)


def test_locked_vault_blocks_read(environment):

    vault = environment[0]
    task = environment[6]
    versions = environment[7]

    versions.bind(task.id)

    vault.lock()

    with pytest.raises(RecoveryJournalError):
        versions.get(task.id)


def test_persistence_after_restart(environment):

    vault = environment[0]
    path = environment[1]
    task = environment[6]
    versions = environment[7]

    original = versions.bind(task.id)

    vault.lock()

    reopened = Vault(path)
    reopened.unlock(MASTER)

    try:

        journal = RecoveryJournal(
            reopened,
            path,
        )

        repository = RotationRepository(
            journal,
        )

        restored = RotationVersionStore(
            journal,
            repository,
        )

        assert restored.get(task.id) == original
        assert restored.compare(task.id).matches

    finally:
        reopened.lock()


def test_transactional_validation(environment):

    path = environment[1]
    task = environment[6]
    versions = environment[7]

    versions.bind(task.id)

    connection = sqlite3.connect(path)

    try:

        connection.execute("BEGIN IMMEDIATE")

        result = versions.require_current(
            connection,
            task.id,
            task.account_id,
        )

        assert result.matches

        connection.rollback()

    finally:
        connection.close()


def test_identity_mismatch_rejected(environment):

    path = environment[1]
    task = environment[6]
    versions = environment[7]

    versions.bind(task.id)

    connection = sqlite3.connect(path)

    try:

        connection.execute("BEGIN IMMEDIATE")

        with pytest.raises(RotationVersionError):

            versions.require_current(
                connection,
                task.id,
                "different-account",
            )

        connection.rollback()

    finally:
        connection.close()


def test_password_not_exposed(environment):

    task = environment[6]
    versions = environment[7]

    binding = versions.bind(task.id)

    assert ORIGINAL not in repr(binding)


def test_initialization_preserves_binding(environment):

    task = environment[6]
    versions = environment[7]

    original = versions.bind(task.id)

    versions.initialize()

    assert versions.get(task.id) == original


def test_unresolved_recovery_blocks_binding(environment):

    journal = environment[3]
    task = environment[6]
    versions = environment[7]

    journal.stage(
        task.id,
        task.account_id,
        "Dummy-Replacement-Password!",
    )

    with pytest.raises(RotationVersionError):
        versions.bind(task.id)
