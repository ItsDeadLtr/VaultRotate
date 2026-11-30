import re

from unittest.mock import patch

import pytest

from test_batch_rotation import (
    environment,
    MASTER,
)

from test_stale_claim_inspection import (
    pending_claim,
    recovery_claim,
)

from test_manual_recovery_controller import (
    snapshot,
)

from vaultrotate.storage.execution_identity import (
    ExecutionIdentityController,
    ExecutionIdentityError,
)

from vaultrotate.storage.rotation_lock import (
    rotation_execution_lock,
    RotationLockBusyError,
)


@pytest.fixture
def identity(environment):

    return ExecutionIdentityController(
        environment["journal"],
        environment["queue"]._repository,
        environment["versions"],
    )


def test_identity_renewal(environment, identity):

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ) as lease:

        identity._claims.initialize(lease)

        before = snapshot(environment)

        original = lease.execution_id

        renewed = identity.renew(lease)

        assert renewed != original

        assert lease.execution_id == renewed

        assert re.fullmatch(
            r"[0-9a-f]{64}",
            renewed,
        )

        assert lease.active

        assert snapshot(environment) == before


def test_repeated_identity_renewal(
    environment,
    identity,
):

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ) as lease:

        identifiers = {
            lease.execution_id
        }

        for _ in range(20):

            renewed = identity.renew(lease)

            assert renewed not in identifiers

            identifiers.add(renewed)

        assert len(identifiers) == 21


def test_renewal_preserves_lock(
    environment,
    identity,
):

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ) as lease:

        identity.renew(lease)

        with pytest.raises(
            RotationLockBusyError
        ):

            with rotation_execution_lock(
                environment["path"],
                vault=environment["vault"],
            ):

                pytest.fail(
                    "Execution lock was released."
                )


def test_unresolved_claim_prevents_renewal(
    environment,
    identity,
):

    pending_claim(environment)

    before = snapshot(environment)

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ) as lease:

        original = lease.execution_id

        with pytest.raises(
            ExecutionIdentityError,
            match="unresolved claim",
        ):

            identity.renew(lease)

        assert lease.execution_id == original

    assert snapshot(environment) == before


def test_recovery_prevents_renewal(
    environment,
    identity,
):

    recovery_claim(environment)

    # Simulate missing claim storage while
    # encrypted recovery information remains.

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

        original = lease.execution_id

        with pytest.raises(
            ExecutionIdentityError,
            match="recovery information",
        ):

            identity.renew(lease)

        assert lease.execution_id == original

    assert snapshot(environment) == before


def test_corrupted_claim_prevents_renewal(
    environment,
    identity,
):

    pending_claim(environment)

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            """
            UPDATE execution_claims
            SET encrypted_data = ?
            """,
            (b"invalid",),
        )

    before = snapshot(environment)

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ) as lease:

        original = lease.execution_id

        with pytest.raises(
            ExecutionIdentityError
        ):

            identity.renew(lease)

        assert lease.execution_id == original

    assert snapshot(environment) == before


def test_expired_lease_rejected(
    environment,
    identity,
):

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ) as lease:

        pass

    original = lease.execution_id

    with pytest.raises(
        ExecutionIdentityError
    ):

        identity.renew(lease)

    assert lease.execution_id == original


def test_session_change_prevents_renewal(
    environment,
    identity,
):

    vault = environment["vault"]

    with rotation_execution_lock(
        environment["path"],
        vault=vault,
    ) as lease:

        original = lease.execution_id

        vault.lock()

        assert vault.unlock(MASTER)

        with pytest.raises(
            ExecutionIdentityError
        ):

            identity.renew(lease)

        assert lease.execution_id == original


@pytest.mark.parametrize(
    "lease",
    [None, True, 1, "invalid", object()],
)
def test_invalid_lease_rejected(
    environment,
    identity,
    lease,
):

    with pytest.raises(
        ExecutionIdentityError,
        match="Valid execution lease",
    ):

        identity.renew(lease)


def test_unbound_lease_rejected(
    environment,
    identity,
):

    with rotation_execution_lock(
        environment["path"]
    ) as lease:

        original = lease.execution_id

        with pytest.raises(
            ExecutionIdentityError
        ):

            identity.renew(lease)

        assert lease.execution_id == original


def test_identity_collision_rejected(
    environment,
    identity,
):

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ) as lease:

        identity._claims.initialize(lease)

        original = lease.execution_id

        before = snapshot(environment)

        with patch(
            "vaultrotate.storage.execution_identity."
            "secrets.token_hex",
            return_value=original,
        ):

            with pytest.raises(
                ExecutionIdentityError,
                match="collision",
            ):

                identity.renew(lease)

        assert lease.execution_id == original

        assert snapshot(environment) == before


def test_corrupted_history_prevents_renewal(
    environment,
    identity,
):

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ) as lease:

        identity._claims.initialize(lease)

        original = lease.execution_id

        with environment["journal"]._connection() as connection:

            connection.execute("BEGIN IMMEDIATE")

            connection.execute(
                """
                INSERT INTO claim_resolution_history (
                    execution_id,
                    task_id,
                    account_id,
                    encrypted_data
                )
                VALUES (?, ?, ?, ?)
                """,
                (
                    "a" * 64,
                    "dummy-task",
                    "dummy-account",
                    b"invalid",
                ),
            )

        before = snapshot(environment)

        with pytest.raises(
            ExecutionIdentityError
        ):

            identity.renew(lease)

        assert lease.execution_id == original

        assert snapshot(environment) == before
