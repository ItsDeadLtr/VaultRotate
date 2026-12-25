from owned_rotation_helpers import rotation_owner

import sqlite3


from vaultrotate.core.protected_rotation import ProtectedRotation
from vaultrotate.storage.rotation_version import RotationVersionStore

import pytest

from pydantic import SecretStr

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

from vaultrotate.storage.credential_guard import (
    CredentialGuardError,
    ProtectionReason,
)

from vaultrotate.storage.recovery_journal import (
    RecoveryJournal,
)

from vaultrotate.storage.rotation_repository import (
    RotationRepository,
)

from vaultrotate.storage.persistent_rotation_commit import (
    PersistentRotationCommitter,
)


MASTER = "Dummy-Master-Password!2026"
ORIGINAL = "Dummy-Original-Password!2026"
REPLACEMENT = "Dummy-Replacement-Password!2026"
EDITED = "Dummy-Edited-Password!2026"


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

    yield (
        vault,
        store,
        credential,
        journal,
        repository,
        queue,
    )

    vault.lock()


def edited_credential(credential):

    return credential.model_copy(
        update={
            "password": SecretStr(EDITED)
        }
    )


def test_normal_update_allowed(environment):

    _, store, credential, _, _, _ = environment

    store.update(
        edited_credential(credential)
    )

    updated = store.get(credential.id)

    assert (
        updated.password.get_secret_value()
        == EDITED
    )


def test_normal_delete_allowed(environment):

    _, store, credential, _, _, _ = environment

    assert store.delete(credential.id)
    assert store.get(credential.id) is None


def test_pending_rotation_blocks_update(environment):

    _, store, credential, _, _, queue = environment

    queue.add(credential.id, 100)

    with pytest.raises(CredentialGuardError):

        store.update(
            edited_credential(credential)
        )


def test_pending_rotation_blocks_delete(environment):

    _, store, credential, _, _, queue = environment

    queue.add(credential.id, 100)

    with pytest.raises(CredentialGuardError):

        store.delete(credential.id)


def test_blocked_update_preserves_password(environment):

    _, store, credential, _, _, queue = environment

    queue.add(credential.id, 100)

    with pytest.raises(CredentialGuardError):

        store.update(
            edited_credential(credential)
        )

    original = store.get(credential.id)

    assert (
        original.password.get_secret_value()
        == ORIGINAL
    )


def test_blocked_delete_preserves_account(environment):

    _, store, credential, _, _, queue = environment

    queue.add(credential.id, 100)

    with pytest.raises(CredentialGuardError):

        store.delete(credential.id)

    assert store.get(credential.id) is not None


def test_recovery_blocks_update(environment):

    _, store, credential, journal, _, _ = environment

    journal.stage(
        "orphaned-task",
        credential.id,
        REPLACEMENT,
    )

    with pytest.raises(CredentialGuardError):

        store.update(
            edited_credential(credential)
        )


def test_recovery_blocks_delete(environment):

    _, store, credential, journal, _, _ = environment

    journal.stage(
        "orphaned-task",
        credential.id,
        REPLACEMENT,
    )

    with pytest.raises(CredentialGuardError):

        store.delete(credential.id)


def test_cancelled_task_allows_update(environment):

    _, store, credential, _, _, queue = environment

    task = queue.add(credential.id, 100)

    queue.cancel(task.id)

    store.update(
        edited_credential(credential)
    )

    updated = store.get(credential.id)

    assert (
        updated.password.get_secret_value()
        == EDITED
    )


def test_cancelled_task_allows_delete(environment):

    _, store, credential, _, _, queue = environment

    task = queue.add(credential.id, 100)

    queue.cancel(task.id)

    assert store.delete(credential.id)


def test_cancelled_with_recovery_blocks_delete(
    environment,
):

    _, store, credential, journal, _, queue = environment

    task = queue.add(credential.id, 100)

    journal.stage(
        task.id,
        credential.id,
        REPLACEMENT,
    )

    # Deliberately simulate a cancelled task retaining recovery.
    with sqlite3.connect(environment[0].path) as connection:

        connection.execute(
            "UPDATE rotation_tasks SET state = ? WHERE id = ?",
            (RotationState.CANCELLED.value, task.id),
        )

    protection = store.get_protection(credential.id)

    assert ProtectionReason.PENDING_RECOVERY in protection.reasons
    assert ProtectionReason.ACTIVE_ROTATION not in protection.reasons

    with pytest.raises(CredentialGuardError):

        store.delete(credential.id)


def test_get_protection(environment):

    _, store, credential, _, _, queue = environment

    queue.add(credential.id, 100)

    protection = store.get_protection(
        credential.id
    )

    assert protection.is_protected

    assert (
        ProtectionReason.ACTIVE_ROTATION
        in protection.reasons
    )


def test_unprotected_status(environment):

    _, store, credential, _, _, _ = environment

    protection = store.get_protection(
        credential.id
    )

    assert protection.can_edit
    assert protection.can_delete


def test_locked_vault_blocks_protection_read(
    environment,
):

    vault, store, credential, _, _, _ = environment

    vault.lock()

    with pytest.raises(PermissionError):

        store.get_protection(credential.id)


def test_other_accounts_unaffected(environment):

    _, store, credential, _, _, queue = environment

    queue.add(credential.id, 100)

    second = Credential(
        name="Second Account",
        url="https://second.example.invalid",
        username="dummy-user",
        password=ORIGINAL,
    )

    store.add(second)

    store.update(
        edited_credential(second)
    )

    assert store.delete(second.id)

    assert store.get(credential.id) is not None


def test_protected_account_remains_readable(
    environment,
):

    _, store, credential, _, _, queue = environment

    queue.add(credential.id, 100)

    existing = store.get(credential.id)

    assert (
        existing.password.get_secret_value()
        == ORIGINAL
    )


def test_authorized_atomic_rotation_allowed(
    rotation_owner,
    environment,
):

    (
        _, store, credential,
        journal, repository, queue,
    ) = environment

    task = queue.add(credential.id, 100)

    lifecycle = build_protected_lifecycle(journal, repository, task)

    lease = rotation_owner.start(lifecycle, task.id)

    lifecycle.stage_replacement(
        task.id,
        REPLACEMENT,
        lease=lease,
    )

    lifecycle.prepare_website_change(task.id, lease=lease)

    lifecycle.confirm_website_changed(task.id, lease=lease)

    lifecycle.confirm_password_verified(task.id, lease=lease)

    committer = PersistentRotationCommitter(journal, repository, RotationVersionStore(journal, repository))

    result = committer.finalize(task.id, lease=lease)

    assert result.state == RotationState.COMPLETED

    updated = store.get(credential.id)

    assert (
        updated.password.get_secret_value()
        == REPLACEMENT
    )


def test_completed_rotation_allows_update(
    rotation_owner,
    environment,
):

    (
        _, store, credential,
        journal, repository, queue,
    ) = environment

    task = queue.add(credential.id, 100)

    lifecycle = build_protected_lifecycle(journal, repository, task)

    lease = rotation_owner.start(lifecycle, task.id)

    lifecycle.stage_replacement(
        task.id,
        REPLACEMENT,
        lease=lease,
    )

    lifecycle.prepare_website_change(task.id, lease=lease)
    lifecycle.confirm_website_changed(task.id, lease=lease)
    lifecycle.confirm_password_verified(task.id, lease=lease)

    committer = PersistentRotationCommitter(journal, repository, RotationVersionStore(journal, repository))

    committer.finalize(task.id, lease=lease)

    updated = store.get(credential.id)

    store.update(
        edited_credential(updated)
    )

    assert (
        store.get(credential.id)
        .password.get_secret_value()
        == EDITED
    )


def test_recovery_survives_blocked_mutation(
    environment,
):

    _, store, credential, journal, _, _ = environment

    journal.stage(
        "recovery-task",
        credential.id,
        REPLACEMENT,
    )

    with pytest.raises(CredentialGuardError):

        store.delete(credential.id)

    recovery = journal.get("recovery-task")

    assert (
        recovery.replacement_password.get_secret_value()
        == REPLACEMENT
    )


def test_protected_identity_cannot_be_recreated(
    environment,
):

    _, store, credential, journal, _, _ = environment

    store.delete(credential.id)

    journal.stage(
        "recovery-task",
        credential.id,
        REPLACEMENT,
    )

    with pytest.raises(CredentialGuardError):

        store.add(credential)

    assert store.get(credential.id) is None


def test_legacy_vault_compatibility(tmp_path):

    vault = Vault(tmp_path / "legacy.db")
    vault.create(MASTER)

    try:

        store = CredentialStore(vault)

        credential = Credential(
            name="Legacy Account",
            url="https://legacy.example.invalid",
            username="dummy-user",
            password=ORIGINAL,
        )

        store.add(credential)

        store.update(
            edited_credential(credential)
        )

        assert (
            store.get(credential.id)
            .password.get_secret_value()
            == EDITED
        )

        assert store.delete(credential.id)

    finally:
        vault.lock()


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

