import pytest

from test_batch_rotation import (
    environment,
    add_account,
    make_batch,
)

from vaultrotate.core.adapter_result import (
    AdapterResult,
)

from vaultrotate.core.rotation import (
    RotationState,
)

from vaultrotate.core.rotation_executor import (
    ChangeOutcome,
)

from vaultrotate.core.batch_rotation import (
    BatchStatus,
)

from vaultrotate.storage.execution_claim import (
    ExecutionClaimStore,
)


@pytest.fixture
def claims(environment):

    return ExecutionClaimStore(
        environment["journal"],
        environment["queue"]._repository,
        environment["versions"],
    )


def test_callbacks_require_persistent_claim(
    environment,
    claims,
):

    task = add_account(
        environment,
        "ownership-simulation",
    )

    observed = []

    def inspect_claim(current, expected_state):

        claim = claims.inspect()

        assert claim is not None
        assert claim.task_id == current.id
        assert claim.account_id == current.account_id

        persisted = environment["queue"].get(
            current.id
        )

        assert persisted.state == expected_state

        observed.append(claim.execution_id)

    def authenticate(current):

        inspect_claim(
            current,
            RotationState.PENDING,
        )

        return AdapterResult.authenticated()

    def change(current, password):

        inspect_claim(
            current,
            RotationState.RECOVERY_REQUIRED,
        )

        return ChangeOutcome.CHANGED

    def verify(current, password):

        inspect_claim(
            current,
            RotationState.CHANGED,
        )

        return True

    report = make_batch(
        environment,
        authentication=authenticate,
        change=change,
        verify=verify,
    ).run()

    assert report.status == BatchStatus.COMPLETED

    assert report.completed == 1

    assert len(observed) == 3

    assert len(set(observed)) == 1

    assert claims.inspect() is None

    assert environment["journal"].count() == 0

    assert (
        environment["queue"].get(task.id).state
        == RotationState.COMPLETED
    )

def test_distinct_execution_identity_per_task(
    environment,
    claims,
):

    tasks = [
        add_account(
            environment,
            f"identity-simulation-{index}",
        )
        for index in range(3)
    ]

    observed = {}

    def authenticate(task):

        claim = claims.inspect()

        assert claim is not None
        assert claim.task_id == task.id
        assert claim.account_id == task.account_id

        observed[task.id] = claim.execution_id

        return AdapterResult.authenticated()

    report = make_batch(
        environment,
        authentication=authenticate,
    ).run()

    assert report.status == BatchStatus.COMPLETED

    assert report.completed == 3

    assert len(observed) == 3

    assert len(set(observed.values())) == 3

    assert claims.inspect() is None

    for task in tasks:

        assert (
            environment["queue"].get(task.id).state
            == RotationState.COMPLETED
        )


def test_interrupted_execution_blocks_next_batch(
    environment,
    claims,
):

    first = add_account(
        environment,
        "interrupted-simulation",
        risk=100,
    )

    second = add_account(
        environment,
        "untouched-simulation",
        risk=80,
    )

    visited = []

    def authenticate(task):

        visited.append(task.id)

        return AdapterResult.authenticated()

    batch = make_batch(
        environment,
        authentication=authenticate,
        change=lambda task, password: (
            ChangeOutcome.UNCERTAIN
        ),
    )

    first_report = batch.run()

    assert (
        first_report.status
        == BatchStatus.RECOVERY_REQUIRED
    )

    original_claim = claims.inspect()

    assert original_claim is not None
    assert original_claim.task_id == first.id

    assert environment["journal"].count() == 1

    second_report = batch.run()

    assert second_report.attempted == 0

    assert second_report.status in {
        BatchStatus.RECOVERY_REQUIRED,
        BatchStatus.SAFETY_STOP,
    }

    assert claims.inspect() == original_claim

    assert visited == [first.id]

    assert (
        environment["queue"].get(second.id).state
        == RotationState.PENDING
    )

def test_authentication_error_preserves_claim(
    environment,
    claims,
):

    task = add_account(
        environment,
        "authentication-error-simulation",
    )

    report = make_batch(
        environment,
        authentication=lambda task: (
            AdapterResult.error()
        ),
    ).run()

    assert report.status == BatchStatus.SAFETY_STOP

    claim = claims.inspect()

    assert claim is not None
    assert claim.task_id == task.id

    assert environment["journal"].count() == 0

    assert (
        environment["queue"].get(task.id).state
        == RotationState.PENDING
    )
