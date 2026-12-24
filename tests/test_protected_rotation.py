from vaultrotate.storage.execution_claim import (
    ExecutionClaimStore,
)

from vaultrotate.storage.rotation_lock import (
    rotation_execution_lock,
)

from vaultrotate.core.rotation_executor import RotationExecutorError

from vaultrotate.storage.rotation_commit import RotationCommitError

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




@pytest.fixture
def owned_environment(environment):

    vault = environment[0]
    path = environment[1]
    journal = environment[4]
    task = environment[6]
    versions = environment[7]
    protected = environment[8]

    claims = ExecutionClaimStore(
        journal,
        protected._repository,
        versions,
    )

    with rotation_execution_lock(
        path,
        vault=vault,
    ) as lease:

        versions.bind(task.id)

        claims.initialize(lease)

        claims.acquire(
            lease,
            task.id,
        )

        yield (*environment, lease, claims)


def stage(environment):

    task = environment[6]
    versions = environment[7]
    protected = environment[8]

    versions.bind(task.id)

    return protected.stage_replacement(
        task.id,
        REPLACEMENT,
               lease=environment[10],
    )


def prepare(environment):

    stage(environment)

    task = environment[6]
    protected = environment[8]

    return protected.prepare_website_change(
        task.id,
               lease=environment[10],
    )


def verify(environment):

    prepare(environment)

    task = environment[6]
    protected = environment[8]

    protected.confirm_website_changed(task.id, lease=environment[10])

    return protected.confirm_password_verified(
        task.id,
               lease=environment[10],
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


def test_complete_protected_rotation(owned_environment):
    environment = owned_environment

    task = verify(environment)

    result = environment[9].finalize(
        task.id,
        lease=environment[10],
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


def test_missing_binding_blocks_staging(owned_environment):
    environment = owned_environment

    with sqlite3.connect(environment[1]) as connection:

        connection.execute(
            """
            DELETE FROM rotation_versions
            WHERE task_id = ?
            """,
            (environment[6].id,),
        )


    task = environment[6]
    protected = environment[8]

    with pytest.raises(ProtectedRotationError):

        protected.stage_replacement(
            task.id,
            REPLACEMENT,
            lease=environment[10],
        )

    assert environment[4].count() == 0


def test_stale_version_blocks_staging(owned_environment):
    environment = owned_environment

    task = environment[6]
    versions = environment[7]
    protected = environment[8]

    versions.bind(task.id)

    modify_ciphertext(environment)

    with pytest.raises(ProtectedRotationError):

        protected.stage_replacement(
            task.id,
            REPLACEMENT,
            lease=environment[10],
        )

    assert environment[4].count() == 0

    assert (
        environment[5].get(task.id).state
        == RotationState.PENDING
    )


def test_stale_version_blocks_preparation(owned_environment):
    environment = owned_environment

    stage(environment)

    modify_ciphertext(environment)

    task = environment[6]

    with pytest.raises(ProtectedRotationError):

        environment[8].prepare_website_change(
            task.id,
            lease=environment[10],
        )

    assert environment[4].count() == 1

    assert (
        environment[5].get(task.id).state
        == RotationState.GENERATED
    )


def test_stale_version_blocks_confirmation(owned_environment):
    environment = owned_environment

    prepare(environment)

    modify_ciphertext(environment)

    task = environment[6]

    with pytest.raises(ProtectedRotationError):

        environment[8].confirm_website_changed(
            task.id,
            lease=environment[10],
        )

    assert environment[4].count() == 1

    assert (
        environment[5].get(task.id).state
        == RotationState.RECOVERY_REQUIRED
    )


def test_stale_version_blocks_verification(owned_environment):
    environment = owned_environment

    prepare(environment)

    task = environment[6]
    protected = environment[8]

    protected.confirm_website_changed(
        task.id,
        lease=environment[10],
    )

    modify_ciphertext(environment)

    with pytest.raises(ProtectedRotationError):

        protected.confirm_password_verified(
            task.id,
            lease=environment[10],
        )

    assert environment[4].count() == 1


def test_stale_version_blocks_finalization(owned_environment):
    environment = owned_environment

    task = verify(environment)

    modify_ciphertext(environment)

    with pytest.raises(RotationCommitError, match="Credential version validation failed"):

        environment[9].finalize(task.id, lease=environment[10])

    assert environment[4].count() == 1

    assert (
        environment[5].get(task.id).state
        == RotationState.VERIFIED
    )


def test_missing_binding_blocks_finalization(owned_environment):
    environment = owned_environment

    task = verify(environment)

    with sqlite3.connect(environment[1]) as connection:

        connection.execute(
            """
            DELETE FROM rotation_versions
            WHERE task_id = ?
            """,
            (task.id,),
        )

    with pytest.raises(RotationCommitError, match="Credential version validation failed"):

        environment[9].finalize(task.id, lease=environment[10])

    assert environment[4].count() == 1


def test_tampered_binding_blocks_preparation(owned_environment):
    environment = owned_environment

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

    with pytest.raises(ProtectedRotationError):

        environment[8].prepare_website_change(
            task.id,
            lease=environment[10],
        )

    assert environment[4].count() == 1


def test_atomic_staging_rollback(owned_environment):
    environment = owned_environment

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

    with pytest.raises(ProtectedRotationError):

        environment[8].stage_replacement(
            task.id,
            REPLACEMENT,
            lease=environment[10],
        )

    assert environment[4].count() == 0

    assert (
        environment[5].get(task.id).state
        == RotationState.PENDING
    )


def test_preparation_failure_preserves_record(owned_environment):
    environment = owned_environment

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

    with pytest.raises(ProtectedRotationError):

        environment[8].prepare_website_change(
            task.id,
            lease=environment[10],
        )

    assert environment[4].count() == 1

    assert (
        environment[5].get(task.id).state
        == RotationState.GENERATED
    )


def test_duplicate_staging_rejected(owned_environment):
    environment = owned_environment

    stage(environment)

    task = environment[6]

    with pytest.raises(ProtectedRotationError):

        environment[8].stage_replacement(
            task.id,
            REPLACEMENT,
            lease=environment[10],
        )

    assert environment[4].count() == 1


def test_unprepared_change_rejected(owned_environment):
    environment = owned_environment

    stage(environment)

    task = environment[6]

    with pytest.raises(ProtectedRotationError):

        environment[8].confirm_website_changed(
            task.id,
            lease=environment[10],
        )


def test_preparation_returns_correct_password(owned_environment):
    environment = owned_environment

    password = prepare(environment)

    assert password.get_secret_value() == REPLACEMENT

    assert REPLACEMENT not in repr(password)


def test_preparation_persists_recovery_state(owned_environment):
    environment = owned_environment

    prepare(environment)

    task = environment[6]

    assert (
        environment[5].get(task.id).state
        == RotationState.RECOVERY_REQUIRED
    )


def test_locked_vault_blocks_preparation(owned_environment):
    environment = owned_environment

    stage(environment)

    task = environment[6]

    environment[0].lock()

    with pytest.raises(ProtectedRotationError):

        environment[8].prepare_website_change(
            task.id,
            lease=environment[10],
        )


def test_original_preserved_before_commit(owned_environment):
    environment = owned_environment

    task = verify(environment)

    original = environment[2].get(
        task.account_id
    )

    assert (
        original.password.get_secret_value()
        == ORIGINAL
    )


def test_finalization_is_idempotent(owned_environment):

    environment = owned_environment

    task = verify(environment)

    lease = environment[10]
    claims = environment[11]

    first = environment[9].finalize(
        task.id,
        lease=lease,
    )

    assert first.state == RotationState.COMPLETED

    assert claims.inspect() is None

    with environment[4]._connection() as connection:

        before = tuple(connection.iterdump())

    with pytest.raises(RotationCommitError):

        environment[9].finalize(
            task.id,
            lease=lease,
        )

    with environment[4]._connection() as connection:

        after = tuple(connection.iterdump())

    assert before == after

    assert environment[5].get(task.id) == first

    assert environment[4].count() == 0

    assert claims.inspect() is None

# Protected rotation executor tests

from vaultrotate.core.rotation_executor import (
    ProtectedRotationExecutor,
    RotationExecutorError,
    ChangeOutcome,
    ExecutionStatus,
    ExecutionStage,
    generate_replacement,
)


def make_executor(
    environment,
    change_adapter=None,
    verification_adapter=None,
    password_factory=None,
    *,
    bind=True,
):

    task = environment[6]
    versions = environment[7]

    if bind:
        versions.bind(task.id)

    if change_adapter is None:

        change_adapter = (
            lambda task, password:
            ChangeOutcome.CHANGED
        )

    if verification_adapter is None:

        verification_adapter = (
            lambda task, password: True
        )

    if password_factory is None:

        password_factory = (
            lambda: REPLACEMENT
        )

    return ProtectedRotationExecutor(
        environment[5],
        versions,
        environment[8],
        environment[9],
        change_adapter,
        verification_adapter,
        password_factory=password_factory,
    )


def test_executor_complete_rotation(owned_environment):

    environment = owned_environment

    executor = make_executor(environment)

    task = environment[6]

    report = executor.execute(task.id, _lease=environment[10])

    assert report.completed

    assert (
        report.status
        == ExecutionStatus.COMPLETED
    )

    assert (
        report.stage
        == ExecutionStage.COMPLETE
    )

    updated = environment[2].get(
        task.account_id
    )

    assert (
        updated.password.get_secret_value()
        == REPLACEMENT
    )

    assert environment[4].count() == 0

    assert (
        environment[5].get(task.id).state
        == RotationState.COMPLETED
    )


def test_executor_missing_binding(environment):

    executor = make_executor(
        environment,
        bind=False,
    )

    report = executor.execute(
        environment[6].id
    )

    assert (
        report.status
        == ExecutionStatus.SAFETY_STOP
    )

    assert environment[4].count() == 0


def test_executor_missing_task(environment):

    executor = make_executor(environment)

    report = executor.execute(
        "missing-task"
    )

    assert (
        report.status
        == ExecutionStatus.SAFETY_STOP
    )


def test_executor_stale_version(owned_environment):

    environment = owned_environment

    executor = make_executor(environment)

    modify_ciphertext(environment)

    report = executor.execute(
        environment[6].id, _lease=environment[10])

    assert (
        report.status
        == ExecutionStatus.SAFETY_STOP
    )

    assert environment[4].count() == 0


@pytest.mark.parametrize(
    "outcome",
    [
        ChangeOutcome.REJECTED,
        ChangeOutcome.UNCERTAIN,
        ChangeOutcome.AUTHENTICATION_REQUIRED,
    ],
)
def test_executor_uncertain_change_preserved(
    owned_environment,
    outcome,
):

    environment = owned_environment

    executor = make_executor(
        environment,
        change_adapter=lambda task, password: outcome,
    )

    task = environment[6]

    report = executor.execute(task.id, _lease=environment[10])

    assert report.requires_recovery

    assert report.change_outcome == outcome

    assert environment[4].count() == 1

    assert (
        environment[5].get(task.id).state
        == RotationState.RECOVERY_REQUIRED
    )

    original = environment[2].get(
        task.account_id
    )

    assert (
        original.password.get_secret_value()
        == ORIGINAL
    )


def test_executor_verification_failure(owned_environment):

    environment = owned_environment

    executor = make_executor(
        environment,
        verification_adapter=(
            lambda task, password: False
        ),
    )

    task = environment[6]

    report = executor.execute(task.id, _lease=environment[10])

    assert report.requires_recovery

    assert (
        report.stage
        == ExecutionStage.VERIFICATION
    )

    assert environment[4].count() == 1

    assert (
        environment[5].get(task.id).state
        == RotationState.CHANGED
    )


def test_executor_invalid_verification_result(
    owned_environment,
):

    environment = owned_environment

    executor = make_executor(
        environment,
        verification_adapter=(
            lambda task, password: 1
        ),
    )

    report = executor.execute(
        environment[6].id, _lease=environment[10])

    assert report.requires_recovery

    assert environment[4].count() == 1


def test_executor_invalid_change_result(
    owned_environment,
):

    environment = owned_environment

    executor = make_executor(
        environment,
        change_adapter=(
            lambda task, password: None
        ),
    )

    report = executor.execute(
        environment[6].id, _lease=environment[10])

    assert report.requires_recovery

    assert environment[4].count() == 1


def test_executor_change_adapter_exception(
    owned_environment,
):

    environment = owned_environment

    def adapter(task, password):

        raise RuntimeError(
            "Simulated adapter failure"
        )

    executor = make_executor(
        environment,
        change_adapter=adapter,
    )

    report = executor.execute(
        environment[6].id, _lease=environment[10])

    assert report.requires_recovery

    assert environment[4].count() == 1


def test_executor_verification_exception(
    owned_environment,
):

    environment = owned_environment

    def adapter(task, password):

        raise RuntimeError(
            "Simulated verification failure"
        )

    executor = make_executor(
        environment,
        verification_adapter=adapter,
    )

    report = executor.execute(
        environment[6].id, _lease=environment[10])

    assert report.requires_recovery

    assert environment[4].count() == 1


def test_executor_recovery_committed_before_change(
    owned_environment,
):

    environment = owned_environment

    def adapter(task, password):

        assert environment[4].count() == 1

        assert (
            environment[5].get(task.id).state
            == RotationState.RECOVERY_REQUIRED
        )

        recovery = environment[4].get(
            task.id
        )

        assert (
            recovery.replacement_password
            .get_secret_value()
            == password.get_secret_value()
        )

        return ChangeOutcome.CHANGED

    executor = make_executor(
        environment,
        change_adapter=adapter,
    )

    report = executor.execute(
        environment[6].id, _lease=environment[10])

    assert report.completed


def test_executor_same_replacement_used(
    owned_environment,
):

    environment = owned_environment

    observed = []

    def change(task, password):

        observed.append(password)

        return ChangeOutcome.CHANGED

    def verify(task, password):

        return (
            password.get_secret_value()
            == observed[0].get_secret_value()
        )

    executor = make_executor(
        environment,
        change_adapter=change,
        verification_adapter=verify,
    )

    report = executor.execute(
        environment[6].id, _lease=environment[10])

    assert report.completed


def test_executor_original_preserved_during_verification(
    owned_environment,
):

    environment = owned_environment

    def verify(task, password):

        original = environment[2].get(
            task.account_id
        )

        assert (
            original.password.get_secret_value()
            == ORIGINAL
        )

        assert environment[4].count() == 1

        return True

    executor = make_executor(
        environment,
        verification_adapter=verify,
    )

    report = executor.execute(
        environment[6].id, _lease=environment[10])

    assert report.completed


def test_executor_finalization_failure(owned_environment):

    environment = owned_environment

    executor = make_executor(environment)

    with sqlite3.connect(
        environment[1]
    ) as connection:

        connection.execute(
            """
            CREATE TRIGGER block_executor_commit
            BEFORE UPDATE ON credentials
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Simulated commit failure'
                );
            END
            """
        )

    task = environment[6]

    report = executor.execute(task.id, _lease=environment[10])

    assert report.requires_recovery

    assert (
        report.stage
        == ExecutionStage.FINALIZATION
    )

    assert environment[4].count() == 1

    assert (
        environment[5].get(task.id).state
        == RotationState.VERIFIED
    )

    original = environment[2].get(
        task.account_id
    )

    assert (
        original.password.get_secret_value()
        == ORIGINAL
    )


def test_executor_cancelled_before_staging(
    environment,
):

    executor = make_executor(environment)

    report = executor.execute(
        environment[6].id,
        cancellation_callback=lambda: True,
    )

    assert (
        report.status
        == ExecutionStatus.CANCELLED
    )

    assert environment[4].count() == 0


def test_executor_cancelled_after_change(
    owned_environment,
):

    environment = owned_environment

    cancelled = False

    def adapter(task, password):

        nonlocal cancelled

        cancelled = True

        return ChangeOutcome.CHANGED

    executor = make_executor(
        environment,
        change_adapter=adapter,
    )

    report = executor.execute(
        environment[6].id,
        cancellation_callback=lambda: cancelled, _lease=environment[10])

    assert report.requires_recovery

    assert environment[4].count() == 1


@pytest.mark.parametrize(
    "invalid",
    [
        None,
        "",
        "short",
        123,
        "x" * 129,
    ],
)
def test_executor_invalid_generated_password(
    owned_environment,
    invalid,
):

    environment = owned_environment

    executor = make_executor(
        environment,
        password_factory=lambda: invalid,
    )

    report = executor.execute(
        environment[6].id, _lease=environment[10])

    assert (
        report.status
        == ExecutionStatus.SAFETY_STOP
    )

    assert environment[4].count() == 0


def test_executor_password_factory_exception(
    owned_environment,
):

    environment = owned_environment

    def factory():

        raise RuntimeError(
            "Simulated generation failure"
        )

    executor = make_executor(
        environment,
        password_factory=factory,
    )

    report = executor.execute(
        environment[6].id, _lease=environment[10])

    assert (
        report.status
        == ExecutionStatus.SAFETY_STOP
    )

    assert environment[4].count() == 0


def test_executor_locked_vault(environment):

    executor = make_executor(environment)

    environment[0].lock()

    with pytest.raises(RotationExecutorError, match="Vault must be unlocked"):
        executor.execute(environment[6].id)



def test_executor_does_not_repeat_completed_rotation(
    owned_environment,
):

    environment = owned_environment

    executor = make_executor(environment)

    task = environment[6]

    first = executor.execute(task.id, _lease=environment[10])
    second = executor.execute(task.id, _lease=environment[10])

    assert first.completed

    assert (
        second.status
        == ExecutionStatus.SAFETY_STOP
    )

    assert environment[4].count() == 0


def test_executor_preserves_interrupted_rotation(
    owned_environment,
):

    environment = owned_environment

    executor = make_executor(
        environment,
        change_adapter=(
            lambda task, password:
            ChangeOutcome.UNCERTAIN
        ),
    )

    task = environment[6]

    first = executor.execute(task.id, _lease=environment[10])
    second = executor.execute(task.id, _lease=environment[10])

    assert first.requires_recovery
    assert second.requires_recovery

    assert environment[4].count() == 1


def test_executor_report_excludes_passwords(
    owned_environment,
):

    environment = owned_environment

    executor = make_executor(environment)

    report = executor.execute(
        environment[6].id, _lease=environment[10])

    assert ORIGINAL not in repr(report)
    assert REPLACEMENT not in repr(report)
    assert MASTER not in repr(report)


def test_secure_replacement_generation():

    passwords = {
        generate_replacement()
        for _ in range(100)
    }

    assert len(passwords) == 100

    assert all(
        len(password) >= 32
        for password in passwords
    )
