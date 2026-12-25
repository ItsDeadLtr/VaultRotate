from lock_platform_helpers import make_lock_permissions_unsafe

import sqlite3

from threading import Event, Thread

import pytest

from test_batch_rotation import (
    environment,
    MASTER,
)

from vaultrotate.storage.recovery_journal import (
    RecoveryJournal,
)

from vaultrotate.storage.rotation_lock import (
    rotation_execution_lock,
)

from vaultrotate.storage.execution_transaction import (
    ExecutionTransactionError,
    require_execution_owner,
    execution_transaction,
)


@pytest.fixture
def transaction_environment(environment):

    with sqlite3.connect(
        environment["path"]
    ) as connection:

        connection.execute(
            """
            CREATE TABLE transaction_test (
                value TEXT NOT NULL
            )
            """
        )

    return environment


def acquire_lock(environment):

    return rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    )


def read_values(environment):

    with sqlite3.connect(
        environment["path"]
    ) as connection:

        rows = connection.execute(
            """
            SELECT value
            FROM transaction_test
            """
        ).fetchall()

    return [
        row[0]
        for row in rows
    ]


def insert_value(connection):

    connection.execute(
        """
        INSERT INTO transaction_test (value)
        VALUES (?)
        """,
        ("dummy-value",),
    )


def test_valid_execution_owner(environment):

    with acquire_lock(environment) as lease:

        require_execution_owner(
            environment["journal"],
            lease,
        )


@pytest.mark.parametrize(
    "lease",
    [
        None,
        False,
        True,
        "invalid",
        object(),
    ],
)
def test_invalid_owner_rejected(environment, lease):

    with pytest.raises(ExecutionTransactionError):

        require_execution_owner(
            environment["journal"],
            lease,
        )


def test_transaction_is_active(environment):

    with acquire_lock(environment) as lease:

        with execution_transaction(
            environment["journal"],
            lease,
        ) as connection:

            assert connection.in_transaction


def test_transaction_commits(
    transaction_environment,
):

    environment = transaction_environment

    with acquire_lock(environment) as lease:

        with execution_transaction(
            environment["journal"],
            lease,
        ) as connection:

            insert_value(connection)

    assert read_values(environment) == [
        "dummy-value"
    ]


def test_transaction_rolls_back_on_error(
    transaction_environment,
):

    environment = transaction_environment

    with acquire_lock(environment) as lease:

        with pytest.raises(RuntimeError):

            with execution_transaction(
                environment["journal"],
                lease,
            ) as connection:

                insert_value(connection)

                raise RuntimeError(
                    "Simulated transaction failure."
                )

    assert read_values(environment) == []


def test_expired_lease_rejected(
    transaction_environment,
):

    environment = transaction_environment

    with acquire_lock(environment) as lease:
        pass

    with pytest.raises(ExecutionTransactionError):

        with execution_transaction(
            environment["journal"],
            lease,
        ) as connection:

            insert_value(connection)

    assert read_values(environment) == []


def test_unbound_lease_rejected(environment):

    with rotation_execution_lock(
        environment["path"]
    ) as lease:

        with pytest.raises(ExecutionTransactionError):

            with execution_transaction(
                environment["journal"],
                lease,
            ):
                pass


def test_invalidated_session_rejected(
    transaction_environment,
):

    environment = transaction_environment

    with acquire_lock(environment) as lease:

        environment["vault"].lock()

        with pytest.raises(ExecutionTransactionError):

            with execution_transaction(
                environment["journal"],
                lease,
            ) as connection:

                insert_value(connection)

    assert read_values(environment) == []


def test_reunlock_does_not_restore_ownership(
    transaction_environment,
):

    environment = transaction_environment

    with acquire_lock(environment) as lease:

        environment["vault"].lock()

        assert environment["vault"].unlock(MASTER)

        with pytest.raises(ExecutionTransactionError):

            with execution_transaction(
                environment["journal"],
                lease,
            ) as connection:

                insert_value(connection)

    assert read_values(environment) == []


def test_session_change_inside_transaction_rolls_back(
    transaction_environment,
):

    environment = transaction_environment

    with acquire_lock(environment) as lease:

        with pytest.raises(ExecutionTransactionError):

            with execution_transaction(
                environment["journal"],
                lease,
            ) as connection:

                insert_value(connection)

                environment["vault"].lock()

    assert read_values(environment) == []


def test_lock_reunlock_inside_transaction_rolls_back(
    transaction_environment,
):

    environment = transaction_environment

    with acquire_lock(environment) as lease:

        with pytest.raises(ExecutionTransactionError):

            with execution_transaction(
                environment["journal"],
                lease,
            ) as connection:

                insert_value(connection)

                environment["vault"].lock()

                assert environment["vault"].unlock(
                    MASTER
                )

    assert read_values(environment) == []


def test_transaction_rejects_wrong_database(
    environment,
    tmp_path,
):

    second = tmp_path / "second.db"

    second.touch(mode=0o600)

    wrong_journal = RecoveryJournal(
        environment["vault"],
        second,
    )

    with acquire_lock(environment) as lease:

        with pytest.raises(ExecutionTransactionError):

            with execution_transaction(
                wrong_journal,
                lease,
            ):
                pass


def test_early_rollback_detected(
    transaction_environment,
):

    environment = transaction_environment

    with acquire_lock(environment) as lease:

        with pytest.raises(
            ExecutionTransactionError,
            match="ended unexpectedly",
        ):

            with execution_transaction(
                environment["journal"],
                lease,
            ) as connection:

                insert_value(connection)

                connection.rollback()

    assert read_values(environment) == []


def test_cross_thread_lease_rejected(
    transaction_environment,
):

    environment = transaction_environment

    results = []

    def competing_thread(lease):

        try:

            with execution_transaction(
                environment["journal"],
                lease,
            ) as connection:

                insert_value(connection)

        except ExecutionTransactionError:

            results.append("rejected")

    with acquire_lock(environment) as lease:

        worker = Thread(
            target=competing_thread,
            args=(lease,),
        )

        worker.start()
        worker.join(timeout=5)

        assert not worker.is_alive()

    assert results == ["rejected"]

    assert read_values(environment) == []


def test_concurrent_lock_waits_for_transaction(
    transaction_environment,
):

    environment = transaction_environment

    vault = environment["vault"]

    started = Event()
    finished = Event()

    def lock_vault():

        started.set()

        vault.lock()

        finished.set()

    worker = Thread(target=lock_vault)

    try:

        with acquire_lock(environment) as lease:

            with execution_transaction(
                environment["journal"],
                lease,
            ) as connection:

                insert_value(connection)

                worker.start()

                assert started.wait(timeout=5)

                # The other thread cannot lock the
                # vault until the transaction ends.

                assert not finished.wait(
                    timeout=0.1
                )

    finally:

        if worker.ident is not None:

            worker.join(timeout=5)

    assert finished.is_set()

    assert not vault.is_unlocked

    assert read_values(environment) == [
        "dummy-value"
    ]


def test_failed_transaction_allows_retry(
    transaction_environment,
):

    environment = transaction_environment

    with acquire_lock(environment) as lease:

        with pytest.raises(ValueError):

            with execution_transaction(
                environment["journal"],
                lease,
            ) as connection:

                insert_value(connection)

                raise ValueError(
                    "Simulated failure."
                )

        with execution_transaction(
            environment["journal"],
            lease,
        ) as connection:

            insert_value(connection)

    assert read_values(environment) == [
        "dummy-value"
    ]


def test_lockfile_tampering_rolls_back(
    transaction_environment,
):

    from vaultrotate.storage.rotation_lock import (
        get_rotation_lock_path,
    )

    environment = transaction_environment

    with acquire_lock(environment) as lease:

        with pytest.raises(ExecutionTransactionError):

            with execution_transaction(
                environment["journal"],
                lease,
            ) as connection:

                insert_value(connection)

                make_lock_permissions_unsafe(get_rotation_lock_path(environment["path"]))

    assert read_values(environment) == []
