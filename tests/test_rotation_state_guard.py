from owned_rotation_helpers import rotation_owner

import sqlite3

import pytest

from vaultrotate.core.models import Credential

from vaultrotate.core.rotation import (
    RotationState,
    transition,
)

from vaultrotate.core.rotation_queue import (
    RotationQueue,
)

from vaultrotate.core.persistent_rotation_queue import (
    PersistentRotationQueue,
)

from vaultrotate.core.rotation_lifecycle import (
    RotationLifecycle,
    RotationLifecycleError,
)

from vaultrotate.core.rotation_completion import (
    RotationCompletion,
    RotationCompletionError,
)

from vaultrotate.core.protected_rotation import (
    ProtectedRotation,
)

from vaultrotate.storage.vault import Vault

from vaultrotate.storage.credentials import (
    CredentialStore,
)

from vaultrotate.storage.recovery_journal import (
    RecoveryJournal,
)

from vaultrotate.storage.rotation_repository import (
    RotationRepository,
    RotationRepositoryError,
)

from vaultrotate.storage.rotation_version import (
    RotationVersionStore,
)

from vaultrotate.storage.rotation_commit import (
    RotationCommitter,
    RotationCommitError,
)

from vaultrotate.storage.persistent_rotation_commit import (
    PersistentRotationCommitter,
)

from vaultrotate.storage.rotation_state_guard import (
    RotationStateGuardError,
    require_generic_transition_allowed,
    require_legacy_commit_allowed,
)


MASTER = "Dummy-Master-Password!2026"
ORIGINAL = "Dummy-Original-Password!2026"
REPLACEMENT = "Dummy-Replacement-Password!2026"


@pytest.fixture
def environment(tmp_path, rotation_owner):

    vault = Vault(tmp_path / "vault.db")
    vault.create(MASTER)

    store = CredentialStore(vault)

    credential = Credential(
        name="Security Test Account",
        url="https://example.invalid",
        username="dummy-user",
        password=ORIGINAL,
    )

    store.add(credential)

    journal = RecoveryJournal(
        vault,
        vault.path,
    )

    journal.initialize()

    repository = RotationRepository(journal)
    repository.initialize()

    queue = PersistentRotationQueue(repository)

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

    task = queue.add(
        credential.id,
        100,
    )

    versions.bind(task.id)

    yield {
        "owner": rotation_owner,
        "vault": vault,
        "store": store,
        "credential": credential,
        "journal": journal,
        "repository": repository,
        "queue": queue,
        "versions": versions,
        "protected": protected,
        "committer": committer,
        "task": task,
    }

    vault.lock()


def current_task(environment):

    return environment["repository"].get(
        environment["task"].id
    )


def stage(environment):

    environment["owner"].start(environment["protected"], environment["task"].id)

    return environment[
        "protected"
    ].stage_replacement(
        environment["task"].id,
        REPLACEMENT,
        lease=environment["owner"].lease,
    )


def prepare(environment):

    stage(environment)

    environment[
        "protected"
    ].prepare_website_change(
        environment["task"].id,
        lease=environment["owner"].lease,
    )

    return current_task(environment)


def change(environment):

    prepare(environment)

    return environment[
        "protected"
    ].confirm_website_changed(
        environment["task"].id,
        lease=environment["owner"].lease,
    )


def verify(environment):

    change(environment)

    return environment[
        "protected"
    ].confirm_password_verified(
        environment["task"].id,
        lease=environment["owner"].lease,
    )


def assert_direct_transition_blocked(
    environment,
    target,
):

    previous = current_task(environment)

    updated = transition(
        previous,
        target,
    )

    with pytest.raises(RotationRepositoryError):

        environment["repository"].update(
            previous,
            updated,
        )

    assert current_task(environment) == previous


def test_direct_generation_blocked(environment):

    assert_direct_transition_blocked(
        environment,
        RotationState.GENERATED,
    )

    assert environment["journal"].count() == 0


@pytest.mark.parametrize(
    "target",
    [
        RotationState.CHANGED,
        RotationState.RECOVERY_REQUIRED,
        RotationState.CANCELLED,
        RotationState.FAILED,
    ],
)
def test_generated_transitions_blocked(
    environment,
    target,
):

    stage(environment)

    assert_direct_transition_blocked(
        environment,
        target,
    )

    assert environment["journal"].count() == 1


@pytest.mark.parametrize(
    "target",
    [
        RotationState.CHANGED,
        RotationState.VERIFIED,
    ],
)
def test_recovery_transitions_blocked(
    environment,
    target,
):

    prepare(environment)

    assert_direct_transition_blocked(
        environment,
        target,
    )

    assert environment["journal"].count() == 1


@pytest.mark.parametrize(
    "target",
    [
        RotationState.VERIFIED,
        RotationState.RECOVERY_REQUIRED,
    ],
)
def test_changed_transitions_blocked(
    environment,
    target,
):

    change(environment)

    assert_direct_transition_blocked(
        environment,
        target,
    )


@pytest.mark.parametrize(
    "target",
    [
        RotationState.SAVED,
        RotationState.RECOVERY_REQUIRED,
    ],
)
def test_verified_transitions_blocked(
    environment,
    target,
):

    verify(environment)

    assert_direct_transition_blocked(
        environment,
        target,
    )


def test_direct_completion_blocked(environment):

    with sqlite3.connect(
        environment["vault"].path
    ) as connection:

        connection.execute(
            """
            UPDATE rotation_tasks
            SET state = ?
            WHERE id = ?
            """,
            (
                RotationState.SAVED.value,
                environment["task"].id,
            ),
        )

    assert_direct_transition_blocked(
        environment,
        RotationState.COMPLETED,
    )


def test_pending_cancellation_allowed(environment):

    updated = environment["queue"].cancel(
        environment["task"].id
    )

    assert updated.state == RotationState.CANCELLED


def test_pending_failure_allowed(environment):

    updated = environment["queue"].fail(
        environment["task"].id
    )

    assert updated.state == RotationState.FAILED


@pytest.mark.parametrize(
    "operation",
    ["cancel", "fail"],
)
def test_recovery_blocks_pending_termination(
    environment,
    operation,
):

    task = environment["task"]

    environment["journal"].stage(
        task.id,
        task.account_id,
        REPLACEMENT,
    )

    action = getattr(
        environment["queue"],
        operation,
    )

    with pytest.raises(RotationRepositoryError):

        action(task.id)

    assert current_task(
        environment
    ).state == RotationState.PENDING

    assert environment["journal"].count() == 1


def test_legacy_lifecycle_rejects_persistent_queue(
    environment,
):

    with pytest.raises(RotationLifecycleError):

        RotationLifecycle(
            environment["queue"],
            environment["journal"],
        )


def test_legacy_completion_rejects_persistent_queue(
    environment,
):

    with pytest.raises(RotationCompletionError):

        RotationCompletion(
            environment["queue"],
            environment["journal"],
            RotationCommitter(
                environment["journal"]
            ),
        )


def test_legacy_lifecycle_allows_memory_queue(
    environment,
):

    lifecycle = RotationLifecycle(
        RotationQueue(),
        environment["journal"],
    )

    assert lifecycle is not None


def test_legacy_completion_allows_memory_queue(
    environment,
):

    completion = RotationCompletion(
        RotationQueue(),
        environment["journal"],
        RotationCommitter(
            environment["journal"]
        ),
    )

    assert completion is not None


def test_legacy_commit_blocks_persistent_task(
    environment,
):

    verified = verify(environment)

    committer = RotationCommitter(
        environment["journal"]
    )

    with pytest.raises(RotationCommitError):

        committer.commit(verified)

    assert environment["journal"].count() == 1

    assert current_task(
        environment
    ).state == RotationState.VERIFIED

    credential = environment["store"].get(
        environment["credential"].id
    )

    assert (
        credential.password.get_secret_value()
        == ORIGINAL
    )


def test_protected_lifecycle_completes(environment):

    verified = verify(environment)

    completed = environment[
        "committer"
    ].finalize(verified.id, lease=environment["owner"].lease)

    assert completed.state == RotationState.COMPLETED

    assert environment["journal"].count() == 0

    credential = environment["store"].get(
        environment["credential"].id
    )

    assert (
        credential.password.get_secret_value()
        == REPLACEMENT
    )


def test_generic_guard_requires_transaction(
    environment,
):

    previous = current_task(environment)

    updated = transition(
        previous,
        RotationState.CANCELLED,
    )

    with sqlite3.connect(
        environment["vault"].path
    ) as connection:

        with pytest.raises(RotationStateGuardError):

            require_generic_transition_allowed(
                connection,
                previous,
                updated,
            )


def test_legacy_guard_requires_transaction(
    environment,
):

    with sqlite3.connect(
        environment["vault"].path
    ) as connection:

        with pytest.raises(RotationStateGuardError):

            require_legacy_commit_allowed(
                connection,
                environment["task"],
            )
