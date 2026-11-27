from vaultrotate.core.models import Credential
from vaultrotate.storage.credentials import CredentialStore

import sqlite3

import pytest

from vaultrotate.core.rotation import RotationState

from vaultrotate.core.persistent_rotation_queue import (
    PersistentRotationQueue,
)

from vaultrotate.storage.vault import Vault
from vaultrotate.storage.recovery_journal import RecoveryJournal
from vaultrotate.storage.rotation_repository import RotationRepository

from vaultrotate.storage.credential_guard import (
    CredentialGuardError,
    ProtectionReason,
    inspect_protection,
    require_mutation_allowed,
)


MASTER = "Dummy-Master-Password!2026"
ACCOUNT = "dummy-account"
REPLACEMENT = "Dummy-Replacement-Password!2026"


@pytest.fixture
def environment(tmp_path):

    path = tmp_path / "vault.db"

    vault = Vault(path)
    vault.create(MASTER)

    for account_id in ('dummy-account',):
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

    yield vault, path, journal, queue

    vault.lock()


def inspect(environment, account_id=ACCOUNT):

    path = environment[1]

    connection = sqlite3.connect(path)

    try:
        return inspect_protection(
            connection,
            account_id,
        )
    finally:
        connection.close()


def test_unprotected_account(environment):

    protection = inspect(environment)

    assert not protection.is_protected
    assert protection.can_edit
    assert protection.can_delete


def test_pending_rotation_blocks_modification(
    environment,
):

    queue = environment[3]

    queue.add(ACCOUNT, 100)

    protection = inspect(environment)

    assert protection.is_protected
    assert not protection.can_edit
    assert not protection.can_delete

    assert (
        ProtectionReason.ACTIVE_ROTATION
        in protection.reasons
    )


@pytest.mark.parametrize(
    "states",
    [
        [RotationState.GENERATED],
        [
            RotationState.GENERATED,
            RotationState.CHANGED,
        ],
        [
            RotationState.GENERATED,
            RotationState.CHANGED,
            RotationState.VERIFIED,
        ],
        [
            RotationState.GENERATED,
            RotationState.RECOVERY_REQUIRED,
        ],
        [
            RotationState.GENERATED,
            RotationState.CHANGED,
            RotationState.VERIFIED,
            RotationState.SAVED,
        ],
    ],
)
def test_active_states_protected(
    environment,
    states,
):

    queue = environment[3]

    task = queue.add(ACCOUNT, 100)

    for state in states:
        set_test_rotation_state(
            environment[1],
            task.id,
            state,
        )

    assert inspect(environment).is_protected


def test_cancelled_rotation_unprotected(
    environment,
):

    queue = environment[3]

    task = queue.add(ACCOUNT, 100)
    queue.cancel(task.id)

    assert not inspect(environment).is_protected


def test_failed_rotation_unprotected(
    environment,
):

    queue = environment[3]

    task = queue.add(ACCOUNT, 100)
    queue.fail(task.id)

    assert not inspect(environment).is_protected


def test_completed_rotation_unprotected(
    environment,
):

    queue = environment[3]

    task = queue.add(ACCOUNT, 100)

    for state in [
        RotationState.GENERATED,
        RotationState.CHANGED,
        RotationState.VERIFIED,
        RotationState.SAVED,
        RotationState.COMPLETED,
    ]:
        set_test_rotation_state(
            environment[1],
            task.id,
            state,
        )

    assert not inspect(environment).is_protected


def test_orphaned_recovery_protected(environment):

    journal = environment[2]

    journal.stage(
        "orphaned-task",
        ACCOUNT,
        REPLACEMENT,
    )

    protection = inspect(environment)

    assert protection.is_protected

    assert (
        ProtectionReason.PENDING_RECOVERY
        in protection.reasons
    )


def test_cancelled_task_with_recovery_protected(
    environment,
):

    journal = environment[2]
    queue = environment[3]

    task = queue.add(ACCOUNT, 100)

    journal.stage(
        task.id,
        ACCOUNT,
        REPLACEMENT,
    )

    set_test_rotation_state(
        environment[1],
        task.id,
        RotationState.CANCELLED,
    )

    protection = inspect(environment)

    assert ProtectionReason.PENDING_RECOVERY in protection.reasons
    assert ProtectionReason.ACTIVE_ROTATION not in protection.reasons

    assert inspect(environment).is_protected


def test_multiple_protection_reasons(environment):

    journal = environment[2]
    queue = environment[3]

    task = queue.add(ACCOUNT, 100)

    journal.stage(
        task.id,
        ACCOUNT,
        REPLACEMENT,
    )

    protection = inspect(environment)

    assert len(protection.reasons) == 2


def test_other_accounts_unaffected(environment):

    queue = environment[3]

    queue.add(ACCOUNT, 100)

    protection = inspect(
        environment,
        "another-account",
    )

    assert protection.can_edit
    assert protection.can_delete


def test_guard_allows_unprotected_transaction(
    environment,
):

    path = environment[1]

    connection = sqlite3.connect(path)

    try:
        connection.execute("BEGIN IMMEDIATE")

        result = require_mutation_allowed(
            connection,
            ACCOUNT,
        )

        assert result.can_edit

        connection.rollback()

    finally:
        connection.close()


def test_guard_blocks_protected_transaction(
    environment,
):

    path = environment[1]
    queue = environment[3]

    queue.add(ACCOUNT, 100)

    connection = sqlite3.connect(path)

    try:
        connection.execute("BEGIN IMMEDIATE")

        with pytest.raises(CredentialGuardError):

            require_mutation_allowed(
                connection,
                ACCOUNT,
            )

        connection.rollback()

    finally:
        connection.close()


def test_guard_requires_transaction(environment):

    path = environment[1]

    connection = sqlite3.connect(path)

    try:
        with pytest.raises(CredentialGuardError):

            require_mutation_allowed(
                connection,
                ACCOUNT,
            )

    finally:
        connection.close()


def test_legacy_database_compatibility(tmp_path):

    path = tmp_path / "legacy.db"

    vault = Vault(path)
    vault.create(MASTER)

    connection = sqlite3.connect(path)

    try:
        connection.execute("BEGIN IMMEDIATE")

        protection = require_mutation_allowed(
            connection,
            ACCOUNT,
        )

        assert not protection.is_protected

        connection.rollback()

    finally:
        connection.close()
        vault.lock()


def test_report_does_not_expose_password(
    environment,
):

    journal = environment[2]

    journal.stage(
        "recovery-task",
        ACCOUNT,
        REPLACEMENT,
    )

    protection = inspect(environment)

    assert REPLACEMENT not in repr(protection)


def test_inspection_preserves_recovery(
    environment,
):

    journal = environment[2]

    journal.stage(
        "recovery-task",
        ACCOUNT,
        REPLACEMENT,
    )

    inspect(environment)

    assert journal.count() == 1


def test_inspection_preserves_rotation_state(
    environment,
):

    queue = environment[3]

    task = queue.add(ACCOUNT, 100)

    inspect(environment)

    assert queue.get(task.id) == task


def set_test_rotation_state(path, task_id, state):

    # Test-only fixture construction.
    # Never use this to perform a real rotation.

    with sqlite3.connect(path) as connection:

        result = connection.execute(
            "UPDATE rotation_tasks SET state = ? WHERE id = ?",
            (state.value, task_id),
        )

        assert result.rowcount == 1

