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
