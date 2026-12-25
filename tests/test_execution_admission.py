import pytest

from test_batch_rotation import environment

from test_stale_claim_inspection import (
    pending_claim,
    recovery_claim,
)

from test_manual_recovery_controller import (
    snapshot,
)

from vaultrotate.core.rotation import RotationState

from vaultrotate.security.account_access_policy import (
    AccountOperation,
)

from vaultrotate.storage.execution_admission import (
    ExecutionAdmissionController,
    ExecutionAdmissionError,
)

from vaultrotate.storage.rotation_lock import (
    rotation_execution_lock,
)


@pytest.fixture
def admission(environment):

    return ExecutionAdmissionController(
        environment["journal"],
        environment["queue"]._repository,
        environment["versions"],
    )


def test_idle_initialization(
    environment,
    admission,
):

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ) as lease:

        admission.require_idle(lease)

    assert admission._claims.inspect() is None


def test_existing_claim_blocks_idle_admission(
    environment,
    admission,
):

    pending_claim(environment)

    before = snapshot(environment)

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ) as lease:

        with pytest.raises(
            ExecutionAdmissionError,
            match="unresolved execution claim",
        ):

            admission.require_idle(lease)

    assert snapshot(environment) == before


def test_existing_claim_cannot_be_adopted(
    environment,
    admission,
):

    _, task = pending_claim(environment)

    before = snapshot(environment)

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ) as lease:

        with pytest.raises(
            ExecutionAdmissionError,
            match="unresolved execution claim",
        ):

            admission.admit(
                lease,
                task.id,
            )

    assert snapshot(environment) == before


@pytest.mark.parametrize(
    "method",
    [
        "require_authentication_owner",
        "require_generation_owner",
        "require_submission_owner",
        "require_verification_owner",
    ],
)
def test_new_lease_cannot_impersonate_claim_owner(
    environment,
    admission,
    method,
):

    _, task = pending_claim(environment)

    before = snapshot(environment)

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ) as lease:

        with pytest.raises(
            ExecutionAdmissionError
        ):

            getattr(
                admission,
                method,
            )(
                lease,
                task.id,
            )

    assert snapshot(environment) == before


def test_missing_claim_blocks_ownership(
    environment,
    admission,
):

    _, task = pending_claim(environment)

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            "DELETE FROM execution_claims"
        )

    before = snapshot(environment)

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ) as lease:

        with pytest.raises(
            ExecutionAdmissionError
        ):

            admission.require_authentication_owner(
                lease,
                task.id,
            )

    assert snapshot(environment) == before


def test_restricted_account_cannot_receive_claim(
    environment,
    admission,
):

    _, task = pending_claim(environment)

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            "DELETE FROM execution_claims"
        )

    before = snapshot(environment)

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ) as lease:

        with pytest.raises(
            ExecutionAdmissionError,
            match="admission failed",
        ):

            admission.admit(
                lease,
                task.id,
            )

    assert snapshot(environment) == before


@pytest.mark.parametrize(
    "operation",
    [
        None,
        "Authenticate",
        True,
        1,
    ],
)
def test_invalid_operations_rejected(
    environment,
    admission,
    operation,
):

    _, task = pending_claim(environment)

    before = snapshot(environment)

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ) as lease:

        with pytest.raises(
            ExecutionAdmissionError,
            match="Invalid execution operation",
        ):

            admission.require_current(
                lease,
                task.id,
                operation,
                expected_states=frozenset({
                    RotationState.PENDING,
                }),
            )

    assert snapshot(environment) == before


@pytest.mark.parametrize(
    "states",
    [
        None,
        frozenset(),
        frozenset({"Pending rotation"}),
        {RotationState.PENDING},
        [RotationState.PENDING],
    ],
)
def test_invalid_expected_states_rejected(
    environment,
    admission,
    states,
):

    _, task = pending_claim(environment)

    before = snapshot(environment)

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ) as lease:

        with pytest.raises(
            ExecutionAdmissionError,
            match="Invalid expected execution states",
        ):

            admission.require_current(
                lease,
                task.id,
                AccountOperation.AUTHENTICATE,
                expected_states=states,
            )

    assert snapshot(environment) == before


def test_interrupted_claim_preserved(
    environment,
    admission,
):

    recovery_claim(environment)

    before = snapshot(environment)

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ) as lease:

        with pytest.raises(
            ExecutionAdmissionError
        ):

            admission.require_idle(lease)

    assert snapshot(environment) == before

    assert environment["journal"].count() == 1


def test_expired_lease_cannot_admit(
    environment,
    admission,
):

    _, task = pending_claim(environment)

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ) as lease:

        pass

    before = snapshot(environment)

    with pytest.raises(
        ExecutionAdmissionError
    ):

        admission.admit(
            lease,
            task.id,
        )

    assert snapshot(environment) == before


def test_locked_vault_blocks_admission(
    environment,
    admission,
):

    _, task = pending_claim(environment)

    vault = environment["vault"]

    with rotation_execution_lock(
        environment["path"],
        vault=vault,
    ) as lease:

        vault.lock()

        with pytest.raises(
            ExecutionAdmissionError
        ):

            admission.admit(
                lease,
                task.id,
            )
