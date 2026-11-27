import sqlite3

import pytest

from test_batch_rotation import (
    environment,
    add_account,
    MASTER,
)

from vaultrotate.storage.execution_claim import (
    ExecutionClaimStore,
    encrypt_claim,
)

from vaultrotate.storage.rotation_lock import (
    rotation_execution_lock,
)

from vaultrotate.storage.execution_guard import (
    ExecutionGuardError,
    protected_execution,
)


@pytest.fixture
def guard_environment(environment):

    task = add_account(
        environment,
        "guard-test",
    )

    versions = environment["versions"]

    versions.bind(task.id)

    claims = ExecutionClaimStore(
        environment["journal"],
        environment["queue"]._repository,
        versions,
    )

    with sqlite3.connect(
        environment["path"]
    ) as connection:

        connection.execute(
            """
            CREATE TABLE guard_test (
                value TEXT NOT NULL
            )
            """
        )

    environment["claims"] = claims
    environment["task"] = task

    return environment


def acquire_lock(environment):

    return rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    )


def initialize_claim(environment, lease):

    claims = environment["claims"]

    claims.initialize(lease)

    return claims.acquire(
        lease,
        environment["task"].id,
    )


def guard(environment, lease, task_id=None):

    if task_id is None:

        task_id = environment["task"].id

    return protected_execution(
        environment["journal"],
        environment["queue"]._repository,
        environment["versions"],
        lease,
        task_id,
    )


def insert_value(connection):

    connection.execute(
        """
        INSERT INTO guard_test (value)
        VALUES (?)
        """,
        ("dummy-value",),
    )


def read_values(environment):

    with sqlite3.connect(
        environment["path"]
    ) as connection:

        return connection.execute(
            "SELECT value FROM guard_test"
        ).fetchall()


def test_valid_claim_allows_operation(
    guard_environment,
):

    environment = guard_environment

    with acquire_lock(environment) as lease:

        initialize_claim(environment, lease)

        with guard(environment, lease) as connection:

            insert_value(connection)

    assert read_values(environment) == [
        ("dummy-value",)
    ]


def test_missing_lease_rejected(
    guard_environment,
):

    environment = guard_environment

    with pytest.raises(ExecutionGuardError):

        with guard(environment, None):

            pytest.fail(
                "Unauthorized operation started."
            )

    assert read_values(environment) == []


def test_missing_claim_rejected(
    guard_environment,
):

    environment = guard_environment

    with acquire_lock(environment) as lease:

        environment["claims"].initialize(lease)

        with pytest.raises(ExecutionGuardError):

            with guard(environment, lease):

                pytest.fail(
                    "Operation started without claim."
                )

    assert read_values(environment) == []


def test_expired_lease_rejected(
    guard_environment,
):

    environment = guard_environment

    with acquire_lock(environment) as lease:

        initialize_claim(environment, lease)

    with pytest.raises(ExecutionGuardError):

        with guard(environment, lease):
            pass

    assert read_values(environment) == []


def test_new_owner_cannot_use_old_claim(
    guard_environment,
):

    environment = guard_environment

    with acquire_lock(environment) as lease:

        original = initialize_claim(
            environment,
            lease,
        )

    with acquire_lock(environment) as other:

        with pytest.raises(ExecutionGuardError):

            with guard(environment, other):
                pass

    assert (
        environment["claims"].inspect()
        == original
    )


def test_wrong_task_rejected(
    guard_environment,
):

    environment = guard_environment

    with acquire_lock(environment) as lease:

        initialize_claim(environment, lease)

        second = add_account(
            environment,
            "second-account",
        )

        with pytest.raises(ExecutionGuardError):

            with guard(
                environment,
                lease,
                second.id,
            ):
                pass


def test_missing_task_rejected(
    guard_environment,
):

    environment = guard_environment

    with acquire_lock(environment) as lease:

        initialize_claim(environment, lease)

        with pytest.raises(ExecutionGuardError):

            with guard(
                environment,
                lease,
                "missing-task",
            ):
                pass


def test_corrupted_claim_rejected(
    guard_environment,
):

    environment = guard_environment

    with acquire_lock(environment) as lease:

        initialize_claim(environment, lease)

        with sqlite3.connect(
            environment["path"]
        ) as connection:

            connection.execute(
                """
                UPDATE execution_claims
                SET encrypted_data = ?
                WHERE id = 1
                """,
                (b"invalid-claim",),
            )

        with pytest.raises(ExecutionGuardError):

            with guard(environment, lease):
                pass


def test_deleted_claim_rejected(
    guard_environment,
):

    environment = guard_environment

    with acquire_lock(environment) as lease:

        initialize_claim(environment, lease)

        with sqlite3.connect(
            environment["path"]
        ) as connection:

            connection.execute(
                "DELETE FROM execution_claims"
            )

        with pytest.raises(ExecutionGuardError):

            with guard(environment, lease):
                pass


def test_claim_deletion_rolls_back_operation(
    guard_environment,
):

    environment = guard_environment

    with acquire_lock(environment) as lease:

        original = initialize_claim(
            environment,
            lease,
        )

        with pytest.raises(ExecutionGuardError):

            with guard(
                environment,
                lease,
            ) as connection:

                insert_value(connection)

                connection.execute(
                    "DELETE FROM execution_claims"
                )

        assert (
            environment["claims"].inspect()
            == original
        )

    assert read_values(environment) == []


def test_claim_modification_rolls_back_operation(
    guard_environment,
):

    environment = guard_environment

    with acquire_lock(environment) as lease:

        original = initialize_claim(
            environment,
            lease,
        )

        with pytest.raises(ExecutionGuardError):

            with guard(
                environment,
                lease,
            ) as connection:

                insert_value(connection)

                connection.execute(
                    """
                    UPDATE execution_claims
                    SET encrypted_data = ?
                    """,
                    (b"invalid",),
                )

        assert (
            environment["claims"].inspect()
            == original
        )

    assert read_values(environment) == []


def test_authenticated_claim_change_rolls_back(
    guard_environment,
):

    from dataclasses import replace
    from datetime import timedelta

    environment = guard_environment

    with acquire_lock(environment) as lease:

        original = initialize_claim(
            environment,
            lease,
        )

        modified = replace(
            original,
            created_at=(
                original.created_at
                + timedelta(seconds=1)
            ),
        )

        encrypted = encrypt_claim(
            environment["journal"]._require_key(),
            modified,
        )

        with pytest.raises(
            ExecutionGuardError,
            match="claim changed",
        ):

            with guard(
                environment,
                lease,
            ) as connection:

                insert_value(connection)

                connection.execute(
                    """
                    UPDATE execution_claims
                    SET encrypted_data = ?
                    """,
                    (encrypted,),
                )

        assert (
            environment["claims"].inspect()
            == original
        )

    assert read_values(environment) == []


def test_session_invalidation_rolls_back(
    guard_environment,
):

    environment = guard_environment

    with acquire_lock(environment) as lease:

        original = initialize_claim(
            environment,
            lease,
        )

        with pytest.raises(ExecutionGuardError):

            with guard(
                environment,
                lease,
            ) as connection:

                insert_value(connection)

                environment["vault"].lock()

    assert environment["vault"].unlock(MASTER)

    assert (
        environment["claims"].inspect()
        == original
    )

    assert read_values(environment) == []


def test_operation_exception_preserves_claim(
    guard_environment,
):

    environment = guard_environment

    with acquire_lock(environment) as lease:

        original = initialize_claim(
            environment,
            lease,
        )

        with pytest.raises(ValueError):

            with guard(
                environment,
                lease,
            ) as connection:

                insert_value(connection)

                raise ValueError(
                    "Simulated protected operation failure."
                )

        assert (
            environment["claims"].inspect()
            == original
        )

    assert read_values(environment) == []


def test_successful_operation_retains_claim(
    guard_environment,
):

    environment = guard_environment

    with acquire_lock(environment) as lease:

        original = initialize_claim(
            environment,
            lease,
        )

        with guard(
            environment,
            lease,
        ) as connection:

            insert_value(connection)

        assert (
            environment["claims"].inspect()
            == original
        )


def test_repeated_protected_operations(
    guard_environment,
):

    environment = guard_environment

    with acquire_lock(environment) as lease:

        initialize_claim(environment, lease)

        for _ in range(3):

            with guard(
                environment,
                lease,
            ) as connection:

                insert_value(connection)

    assert read_values(environment) == [
        ("dummy-value",),
        ("dummy-value",),
        ("dummy-value",),
    ]
