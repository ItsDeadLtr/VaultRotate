import pytest

from test_batch_rotation import (
    environment,
    REPLACEMENT,
)

from test_protected_lifecycle_ownership import (
    owned_task,
)

from test_manual_recovery_controller import (
    snapshot,
)

from vaultrotate.storage import (
    execution_admission,
    lifecycle_transaction,
)

from vaultrotate.storage.execution_admission import (
    ExecutionAdmissionController,
    ExecutionAdmissionError,
)

from vaultrotate.security.recovery_crypto import (
    encrypt_recovery,
)

from datetime import datetime, timezone


@pytest.fixture
def admission(environment, owned_task, monkeypatch):

    monkeypatch.setattr(
        execution_admission,
        "require_stored_account_allowed",
        lifecycle_transaction.require_stored_account_allowed,
    )

    return ExecutionAdmissionController(
        environment["journal"],
        environment["queue"]._repository,
        environment["versions"],
    )


@pytest.mark.parametrize(
    "operation",
    [
        "require_authentication_owner",
        "require_generation_owner",
    ],
)
def test_clean_pending_admission(
    environment,
    owned_task,
    admission,
    operation,
):

    task, lease, claim, claims = owned_task

    before = snapshot(environment)

    result = getattr(
        admission,
        operation,
    )(lease, task.id)

    assert result == claim
    assert claims.inspect() == claim
    assert snapshot(environment) == before


@pytest.mark.parametrize(
    "operation",
    [
        "require_authentication_owner",
        "require_generation_owner",
    ],
)
@pytest.mark.parametrize(
    "matching_task",
    [True, False],
)
def test_pending_recovery_blocks_admission(
    environment,
    owned_task,
    admission,
    operation,
    matching_task,
):

    task, lease, claim, claims = owned_task

    journal = environment["journal"]

    recovery_task_id = (
        task.id
        if matching_task
        else "different-dummy-task"
    )

    encrypted_data = encrypt_recovery(
        journal._require_key(),
        recovery_task_id,
        task.account_id,
        REPLACEMENT,
    )

    # Simulate inconsistent persistent storage.
    # No website operation is performed.

    with journal._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            """
            INSERT INTO recovery_journal (
                task_id,
                account_id,
                encrypted_data,
                created_at
            )
            VALUES (?, ?, ?, ?)
            """,
            (
                recovery_task_id,
                task.account_id,
                encrypted_data,
                datetime.now(timezone.utc).isoformat(),
            ),
        )

    before = snapshot(environment)

    with pytest.raises(
        ExecutionAdmissionError,
        match="Pending rotation contains unresolved",
    ):

        getattr(
            admission,
            operation,
        )(lease, task.id)

    assert snapshot(environment) == before

    assert claims.inspect() == claim

    assert journal.count() == 1
