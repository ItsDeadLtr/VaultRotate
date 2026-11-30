from datetime import datetime, timezone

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

from vaultrotate.storage.lifecycle_transaction import (
    LifecycleTransactionError,
    LIFECYCLE_OPERATIONS,
    require_claim_ciphertext,
    validate_recovery_state,
    require_credential_ciphertext,
    lifecycle_transaction,
)

from vaultrotate.storage.rotation_lock import (
    rotation_execution_lock,
)


EXPECTED_TRANSITIONS = {
    (
        RotationState.PENDING,
        RotationState.GENERATED,
    ): AccountOperation.CHANGE_PASSWORD,

    (
        RotationState.GENERATED,
        RotationState.RECOVERY_REQUIRED,
    ): AccountOperation.CHANGE_PASSWORD,

    (
        RotationState.RECOVERY_REQUIRED,
        RotationState.CHANGED,
    ): AccountOperation.CHANGE_PASSWORD,

    (
        RotationState.CHANGED,
        RotationState.VERIFIED,
    ): AccountOperation.VERIFY_PASSWORD,

    (
        RotationState.RECOVERY_REQUIRED,
        RotationState.VERIFIED,
    ): AccountOperation.VERIFY_PASSWORD,
}


def test_supported_lifecycle_transitions():

    assert LIFECYCLE_OPERATIONS == (
        EXPECTED_TRANSITIONS
    )


@pytest.mark.parametrize(
    "state",
    list(RotationState),
)
def test_terminal_finalization_not_supported(state):

    assert (
        state,
        RotationState.COMPLETED,
    ) not in LIFECYCLE_OPERATIONS


@pytest.mark.parametrize(
    "state",
    list(RotationState),
)
def test_deferral_not_supported(state):

    assert (
        state,
        RotationState.DEFERRED,
    ) not in LIFECYCLE_OPERATIONS


def test_claim_ciphertext_is_read_only(
    environment,
):

    pending_claim(environment)

    before = snapshot(environment)

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN")

        ciphertext = require_claim_ciphertext(
            connection
        )

        assert isinstance(ciphertext, bytes)

        assert len(ciphertext) >= 28

    assert snapshot(environment) == before


def test_missing_claim_ciphertext_rejected(
    environment,
):

    pending_claim(environment)

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            "DELETE FROM execution_claims"
        )

        with pytest.raises(
            LifecycleTransactionError,
            match="claim storage is invalid",
        ):

            require_claim_ciphertext(
                connection
            )


def test_pending_task_has_no_recovery(
    environment,
):

    _, task = pending_claim(environment)

    journal = environment["journal"]

    before = snapshot(environment)

    with journal._connection() as connection:

        connection.execute("BEGIN")

        result = validate_recovery_state(
            connection,
            journal._require_key(),
            task,
        )

    assert result is None

    assert snapshot(environment) == before


@pytest.mark.parametrize(
    "state",
    [
        RotationState.GENERATED,
        RotationState.RECOVERY_REQUIRED,
        RotationState.CHANGED,
        RotationState.VERIFIED,
    ],
)
def test_recovery_ciphertext_authenticates(
    environment,
    state,
):

    _, task = recovery_claim(
        environment,
        state,
    )

    journal = environment["journal"]

    before = snapshot(environment)

    with journal._connection() as connection:

        connection.execute("BEGIN")

        ciphertext = validate_recovery_state(
            connection,
            journal._require_key(),
            task,
        )

        assert isinstance(ciphertext, bytes)

    assert snapshot(environment) == before


@pytest.mark.parametrize(
    "state",
    [
        RotationState.GENERATED,
        RotationState.RECOVERY_REQUIRED,
        RotationState.CHANGED,
        RotationState.VERIFIED,
    ],
)
def test_missing_recovery_rejected(
    environment,
    state,
):

    _, task = recovery_claim(
        environment,
        state,
    )

    journal = environment["journal"]

    with journal._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            "DELETE FROM recovery_journal"
        )

        with pytest.raises(
            LifecycleTransactionError,
            match="exactly one encrypted recovery",
        ):

            validate_recovery_state(
                connection,
                journal._require_key(),
                task,
            )


def test_recovery_identity_mismatch_rejected(
    environment,
):

    _, task = recovery_claim(
        environment
    )

    journal = environment["journal"]

    with journal._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            """
            UPDATE recovery_journal
            SET account_id = ?
            WHERE task_id = ?
            """,
            (
                "different-account",
                task.id,
            ),
        )

        with pytest.raises(
            LifecycleTransactionError,
            match="Recovery record identity mismatch",
        ):

            validate_recovery_state(
                connection,
                journal._require_key(),
                task,
            )


def test_credential_ciphertext_available(
    environment,
):

    credential, _ = pending_claim(
        environment
    )

    before = snapshot(environment)

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN")

        ciphertext = require_credential_ciphertext(
            connection,
            credential.id,
        )

        assert isinstance(ciphertext, bytes)

        assert len(ciphertext) >= 28

    assert snapshot(environment) == before


def test_missing_credential_rejected(
    environment,
):

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN")

        with pytest.raises(
            LifecycleTransactionError,
            match="Original credential is unavailable",
        ):

            require_credential_ciphertext(
                connection,
                "nonexistent-account",
            )


@pytest.mark.parametrize(
    "target",
    [
        RotationState.GENERATED,
        RotationState.RECOVERY_REQUIRED,
        RotationState.CHANGED,
        RotationState.VERIFIED,
    ],
)
def test_stale_claim_cannot_authorize_lifecycle(
    environment,
    target,
):

    _, task = pending_claim(
        environment
    )

    before = snapshot(environment)

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ) as lease:

        with pytest.raises(
            LifecycleTransactionError
        ):

            with lifecycle_transaction(
                environment["journal"],
                environment["queue"]._repository,
                environment["versions"],
                lease,
                task.id,
                target_state=target,
            ):

                pytest.fail(
                    "Stale claim authorized a lifecycle mutation."
                )

    assert snapshot(environment) == before


def test_missing_claim_cannot_authorize_lifecycle(
    environment,
):

    _, task = pending_claim(
        environment
    )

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
            LifecycleTransactionError
        ):

            with lifecycle_transaction(
                environment["journal"],
                environment["queue"]._repository,
                environment["versions"],
                lease,
                task.id,
                target_state=RotationState.GENERATED,
            ):

                pytest.fail(
                    "Missing claim authorized a mutation."
                )

    assert snapshot(environment) == before


@pytest.mark.parametrize(
    "target",
    [
        None,
        True,
        1,
        "Password generated",
    ],
)
def test_invalid_target_rejected(
    environment,
    target,
):

    _, task = pending_claim(
        environment
    )

    before = snapshot(environment)

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ) as lease:

        with pytest.raises(
            LifecycleTransactionError,
            match="Invalid target rotation state",
        ):

            with lifecycle_transaction(
                environment["journal"],
                environment["queue"]._repository,
                environment["versions"],
                lease,
                task.id,
                target_state=target,
            ):

                pytest.fail(
                    "Invalid target authorized a mutation."
                )

    assert snapshot(environment) == before
