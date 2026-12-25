from dataclasses import replace

import sqlite3

import pytest

from pydantic import SecretStr

from test_batch_rotation import environment

from test_manual_rotation_management import (
    legacy_rotation,
)

from test_lifecycle_account_policy import (
    set_legacy_state,
)

from test_queue_policy_filtering import (
    REPLACEMENT,
)

from vaultrotate.core.rotation import (
    RotationState,
    RotationTransitionError,
    TERMINAL_STATES,
    ALLOWED_TRANSITIONS,
    create_rotation_task,
    transition,
    cancel_rotation,
    fail_rotation,
)

from vaultrotate.core.manual_recovery import (
    RECOVERABLE_STATES,
)

from vaultrotate.storage.rotation_state_guard import (
    require_legacy_commit_allowed,
    RotationStateGuardError,
)

from vaultrotate.storage.rotation_repository import (
    RotationRepository,
)


MANUAL = RotationState.MANUALLY_RECONCILED


def test_manual_reconciliation_state_value():

    assert MANUAL.value == "Manually reconciled"


def test_manual_reconciliation_is_terminal():

    assert MANUAL in TERMINAL_STATES


def test_manual_reconciliation_is_not_automated_completion():

    assert MANUAL != RotationState.COMPLETED


def test_manual_reconciliation_is_not_failure():

    assert MANUAL != RotationState.FAILED


def test_manual_reconciliation_is_not_cancellation():

    assert MANUAL != RotationState.CANCELLED


def test_manual_reconciliation_is_not_recoverable():

    assert MANUAL not in RECOVERABLE_STATES


def test_manual_reconciliation_has_no_outgoing_transitions():

    assert ALLOWED_TRANSITIONS[MANUAL] == frozenset()


@pytest.mark.parametrize(
    "state",
    list(RotationState),
)
def test_generic_transition_cannot_reconcile(state):

    task = replace(
        create_rotation_task(
            "dummy-account",
            90,
        ),
        state=state,
    )

    with pytest.raises(
        RotationTransitionError
    ):

        transition(task, MANUAL)


@pytest.mark.parametrize(
    "target",
    list(RotationState),
)
def test_reconciled_task_cannot_transition(target):

    task = replace(
        create_rotation_task(
            "dummy-account",
            90,
        ),
        state=MANUAL,
    )

    with pytest.raises(
        RotationTransitionError
    ):

        transition(task, target)


def test_reconciled_task_is_terminal():

    task = replace(
        create_rotation_task(
            "dummy-account",
            90,
        ),
        state=MANUAL,
    )

    assert task.is_terminal

    assert not task.needs_recovery

    assert not task.can_cancel


def test_reconciled_task_cannot_be_cancelled():

    task = replace(
        create_rotation_task(
            "dummy-account",
            90,
        ),
        state=MANUAL,
    )

    with pytest.raises(
        RotationTransitionError
    ):

        cancel_rotation(task)


def test_reconciled_task_cannot_be_failed():

    task = replace(
        create_rotation_task(
            "dummy-account",
            90,
        ),
        state=MANUAL,
    )

    with pytest.raises(
        RotationTransitionError
    ):

        fail_rotation(task)


def simulate_reconciled_task(environment):

    credential, task = legacy_rotation(
        environment
    )

    # Test-only database fixture.
    #
    # Production code must use the protected
    # manual reconciliation controller.

    set_legacy_state(
        environment,
        task.id,
        MANUAL,
    )

    return credential, task


def test_repository_deserializes_manual_state(
    environment,
):

    _, task = simulate_reconciled_task(
        environment
    )

    stored = environment["queue"].get(
        task.id
    )

    assert stored.state == MANUAL

    assert stored.is_terminal


def test_manual_task_not_active(
    environment,
):

    credential, _ = simulate_reconciled_task(
        environment
    )

    assert (
        environment["queue"].active_for_account(
            credential.id
        )
        is None
    )


def test_manual_task_not_pending(
    environment,
):

    simulate_reconciled_task(environment)

    assert environment["queue"].next_pending() is None


def test_manual_task_preserves_history(
    environment,
):

    _, task = simulate_reconciled_task(
        environment
    )

    assert len(environment["queue"]) == 1

    assert environment["queue"].get(task.id) is not None


def test_manual_task_releases_active_protection(
    environment,
):

    credential, _ = simulate_reconciled_task(
        environment
    )

    protection = environment[
        "store"
    ].get_protection(
        credential.id
    )

    assert not protection.is_protected

    assert protection.can_edit

    assert protection.can_delete


def test_recovery_still_blocks_credential_edit(
    environment,
):

    credential, task = simulate_reconciled_task(
        environment
    )

    environment["journal"].stage(
        task.id,
        credential.id,
        REPLACEMENT,
    )

    protection = environment[
        "store"
    ].get_protection(
        credential.id
    )

    assert protection.is_protected

    assert not protection.can_edit

    assert not protection.can_delete


def test_manual_state_allows_local_credential_update(
    environment,
):

    credential, _ = simulate_reconciled_task(
        environment
    )

    updated = credential.model_copy(
        update={
            "password": SecretStr(REPLACEMENT)
        }
    )

    environment["store"].update(updated)

    stored = environment["store"].get(
        credential.id
    )

    assert (
        stored.password.get_secret_value()
        == REPLACEMENT
    )


def test_manual_statistics_are_separate(
    environment,
):

    simulate_reconciled_task(environment)

    statistics = environment[
        "queue"
    ].statistics()

    assert statistics.total == 1

    assert statistics.manually_reconciled == 1

    assert statistics.completed == 0

    assert statistics.failed == 0

    assert statistics.cancelled == 0

    assert statistics.pending == 0

    assert statistics.in_progress == 0

    assert statistics.recovery_required == 0


def test_index_migration_preserves_existing_tasks(
    environment,
):

    _, task = legacy_rotation(environment)

    repository = environment[
        "queue"
    ]._repository

    journal = environment["journal"]

    with journal._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            """
            DROP INDEX IF EXISTS
            unique_active_rotation_account_v2
            """
        )

        connection.execute(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS
            unique_active_rotation_account
            ON rotation_tasks(account_id)
            WHERE state NOT IN (
                'Rotation completed',
                'Cancelled',
                'Failed'
            )
            """
        )

    repository.initialize()

    assert repository.get(task.id) == task

    with journal._connection() as connection:

        indexes = {
            row[0]
            for row in connection.execute(
                """
                SELECT name
                FROM sqlite_master
                WHERE type = 'index'
                """
            )
        }

    assert (
        "unique_active_rotation_account_v2"
        in indexes
    )

    assert (
        "unique_active_rotation_account"
        not in indexes
    )


def test_index_migration_is_repeatable(
    environment,
):

    _, task = legacy_rotation(environment)

    repository = environment[
        "queue"
    ]._repository

    repository.initialize()

    repository.initialize()

    assert repository.get(task.id) == task


def test_index_allows_history_and_new_active_task(
    environment,
):

    credential, original = simulate_reconciled_task(
        environment
    )

    new_task = create_rotation_task(
        credential.id,
        90,
    )

    # Test the SQLite index independently of
    # the account automation admission policy.

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            """
            INSERT INTO rotation_tasks (
                id,
                account_id,
                risk_score,
                state,
                created_at,
                updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                new_task.id,
                new_task.account_id,
                new_task.risk_score,
                new_task.state.value,
                new_task.created_at.isoformat(),
                new_task.updated_at.isoformat(),
            ),
        )

    assert (
        environment["queue"].get(
            original.id
        ).state
        == MANUAL
    )

    assert (
        environment["queue"].active_for_account(
            credential.id
        ).id
        == new_task.id
    )


def test_index_still_rejects_duplicate_active_tasks(
    environment,
):

    credential, _ = legacy_rotation(environment)

    duplicate = create_rotation_task(
        credential.id,
        90,
    )

    with pytest.raises(sqlite3.IntegrityError):

        with environment["journal"]._connection() as connection:

            connection.execute("BEGIN IMMEDIATE")

            connection.execute(
                """
                INSERT INTO rotation_tasks (
                    id,
                    account_id,
                    risk_score,
                    state,
                    created_at,
                    updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    duplicate.id,
                    duplicate.account_id,
                    duplicate.risk_score,
                    duplicate.state.value,
                    duplicate.created_at.isoformat(),
                    duplicate.updated_at.isoformat(),
                ),
            )


def test_legacy_commit_still_rejects_persistent_task_id(
    environment,
):

    _, task = simulate_reconciled_task(
        environment
    )

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        with pytest.raises(
            RotationStateGuardError
        ):

            require_legacy_commit_allowed(
                connection,
                task,
            )


def test_manual_history_not_treated_as_active_by_legacy_guard(
    environment,
):

    credential, _ = simulate_reconciled_task(
        environment
    )

    unrelated_task = create_rotation_task(
        credential.id,
        90,
    )

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        require_legacy_commit_allowed(
            connection,
            unrelated_task,
        )
