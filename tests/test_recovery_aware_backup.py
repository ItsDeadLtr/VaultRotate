from owned_rotation_helpers import rotation_owner

import hashlib
import sqlite3

import pytest

from vaultrotate.core.models import Credential
from vaultrotate.core.rotation import RotationState

from vaultrotate.core.persistent_rotation_queue import (
    PersistentRotationQueue,
)

from vaultrotate.core.protected_rotation import (
    ProtectedRotation,
)

from vaultrotate.storage.vault import Vault
from vaultrotate.storage.credentials import CredentialStore
from vaultrotate.storage.backup import backup_vault
from vaultrotate.storage.backup_verifier import verify_backup

from vaultrotate.storage.recovery_journal import (
    RecoveryJournal,
)

from vaultrotate.storage.rotation_repository import (
    RotationRepository,
)

from vaultrotate.storage.rotation_version import (
    RotationVersionStore,
)

from vaultrotate.storage.persistent_rotation_commit import (
    PersistentRotationCommitter,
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

    task = queue.add(credential.id, 100)

    versions = RotationVersionStore(
        journal,
        repository,
    )

    versions.initialize()
    versions.bind(task.id)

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
        rotation_owner,
    )

    vault.lock()


def stage(environment):

    task = environment[6]

    environment[10].start(environment[8], task.id)

    return environment[8].stage_replacement(
        task.id,
        REPLACEMENT,
        lease=environment[10].lease,
    )


def prepare(environment):

    stage(environment)

    task = environment[6]

    environment[8].prepare_website_change(
        task.id,
        lease=environment[10].lease,
    )


def verify(environment):

    prepare(environment)

    task = environment[6]
    protected = environment[8]

    protected.confirm_website_changed(task.id, lease=environment[10].lease)

    protected.confirm_password_verified(task.id, lease=environment[10].lease)


def create_backup(environment):

    vault = environment[0]

    destination = (
        environment[1].parent / "backup.db"
    )

    return backup_vault(
        vault,
        destination,
    )


def execute(path, statement, parameters=()):

    connection = sqlite3.connect(path)

    try:

        with connection:
            connection.execute(
                statement,
                parameters,
            )

    finally:
        connection.close()


def test_pending_rotation_backup(environment):

    backup = create_backup(environment)

    report = verify_backup(backup, MASTER)

    assert report.valid
    assert report.credentials == 1
    assert report.rotation_tasks == 1
    assert report.version_bindings == 1
    assert report.recovery_records == 0
    assert not report.requires_attention


def test_staged_replacement_backup(environment):

    stage(environment)

    report = verify_backup(
        create_backup(environment),
        MASTER,
    )

    assert report.valid
    assert report.recovery_records == 1
    assert report.requires_attention
    assert report.review_required == 1


def test_interrupted_rotation_backup(environment):

    prepare(environment)

    report = verify_backup(
        create_backup(environment),
        MASTER,
    )

    assert report.valid
    assert report.requires_attention


def test_verified_rotation_backup(environment):

    verify(environment)

    report = verify_backup(
        create_backup(environment),
        MASTER,
    )

    assert report.valid
    assert report.requires_attention
    assert report.review_required == 1


def test_completed_rotation_backup(environment):

    verify(environment)

    task = environment[6]

    environment[9].finalize(task.id, lease=environment[10].lease)

    report = verify_backup(
        create_backup(environment),
        MASTER,
    )

    assert report.valid
    assert not report.requires_attention
    assert report.recovery_records == 0
    assert report.version_bindings == 1


def test_corrupted_recovery_rejected(environment):

    stage(environment)

    backup = create_backup(environment)

    execute(
        backup,
        """
        UPDATE recovery_journal
        SET encrypted_data = ?
        """,
        (b"invalid",),
    )

    report = verify_backup(backup, MASTER)

    assert not report.valid


def test_missing_recovery_rejected(environment):

    stage(environment)

    backup = create_backup(environment)

    execute(
        backup,
        "DELETE FROM recovery_journal",
    )

    report = verify_backup(backup, MASTER)

    assert not report.valid


def test_orphaned_recovery_rejected(environment):

    stage(environment)

    backup = create_backup(environment)

    execute(
        backup,
        "DELETE FROM rotation_versions",
    )

    execute(
        backup,
        "DELETE FROM rotation_tasks",
    )

    report = verify_backup(backup, MASTER)

    assert not report.valid


def test_corrupted_version_tag_rejected(environment):

    backup = create_backup(environment)

    execute(
        backup,
        """
        UPDATE rotation_versions
        SET authentication_tag = ?
        """,
        (b"invalid",),
    )

    assert not verify_backup(
        backup,
        MASTER,
    ).valid


def test_modified_fingerprint_rejected(environment):

    backup = create_backup(environment)

    execute(
        backup,
        """
        UPDATE rotation_versions
        SET fingerprint = ?
        """,
        ("0" * 64,),
    )

    assert not verify_backup(
        backup,
        MASTER,
    ).valid


def test_missing_version_binding_rejected(environment):

    stage(environment)

    backup = create_backup(environment)

    execute(
        backup,
        "DELETE FROM rotation_versions",
    )

    assert not verify_backup(
        backup,
        MASTER,
    ).valid


def test_orphaned_version_rejected(environment):

    backup = create_backup(environment)

    execute(
        backup,
        "DELETE FROM rotation_tasks",
    )

    assert not verify_backup(
        backup,
        MASTER,
    ).valid


def test_missing_credential_rejected(environment):

    stage(environment)

    backup = create_backup(environment)

    execute(
        backup,
        "DELETE FROM credentials",
    )

    assert not verify_backup(
        backup,
        MASTER,
    ).valid


def test_invalid_rotation_state_rejected(environment):

    backup = create_backup(environment)

    execute(
        backup,
        """
        UPDATE rotation_tasks
        SET state = ?
        """,
        ("Invalid state",),
    )

    assert not verify_backup(
        backup,
        MASTER,
    ).valid


def test_terminal_task_with_recovery_rejected(environment):

    stage(environment)

    backup = create_backup(environment)

    execute(
        backup,
        """
        UPDATE rotation_tasks
        SET state = ?
        """,
        (RotationState.CANCELLED.value,),
    )

    assert not verify_backup(
        backup,
        MASTER,
    ).valid


def test_verification_does_not_modify_backup(environment):

    prepare(environment)

    backup = create_backup(environment)

    before = hashlib.sha256(
        backup.read_bytes()
    ).digest()

    report = verify_backup(
        backup,
        MASTER,
    )

    after = hashlib.sha256(
        backup.read_bytes()
    ).digest()

    assert report.valid
    assert before == after


def test_wrong_master_password_rejected(environment):

    backup = create_backup(environment)

    report = verify_backup(
        backup,
        "Incorrect-Dummy-Password",
    )

    assert not report.valid


def test_report_does_not_expose_passwords(environment):

    prepare(environment)

    report = verify_backup(
        create_backup(environment),
        MASTER,
    )

    assert MASTER not in repr(report)
    assert ORIGINAL not in repr(report)
    assert REPLACEMENT not in repr(report)


def test_legacy_backup_compatibility(tmp_path):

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

        backup = backup_vault(
            vault,
            tmp_path / "legacy-backup.db",
        )

        report = verify_backup(
            backup,
            MASTER,
        )

        assert report.valid
        assert report.credentials == 1
        assert report.rotation_tasks == 0
        assert report.recovery_records == 0
        assert report.version_bindings == 0
        assert not report.requires_attention

    finally:
        vault.lock()


def test_backup_verification_after_vault_lock(environment):

    prepare(environment)

    backup = create_backup(environment)

    environment[0].lock()

    report = verify_backup(
        backup,
        MASTER,
    )

    assert report.valid
    assert report.requires_attention
