import pytest

from test_batch_rotation import environment

from test_stale_claim_inspection import (
    pending_claim,
)

from test_manual_recovery_controller import (
    snapshot,
)

from test_lifecycle_account_policy import (
    create_legacy_intervention,
    set_legacy_state,
)

from vaultrotate.core.rotation import (
    RotationState,
)

from vaultrotate.core.authentication_challenge import (
    ChallengeType,
)

from vaultrotate.storage.execution_claim import (
    ExecutionClaimStore,
    ExecutionClaimError,
)

from vaultrotate.storage.rotation_lock import (
    rotation_execution_lock,
)


@pytest.fixture
def claims(environment):

    return ExecutionClaimStore(
        environment["journal"],
        environment["queue"]._repository,
        environment["versions"],
    )


def test_existing_valid_claim_remains_readable(
    environment,
    claims,
):

    credential, task = pending_claim(
        environment
    )

    before = snapshot(environment)

    claim = claims.inspect()

    assert claim is not None

    assert claim.task_id == task.id

    assert claim.account_id == credential.id

    assert snapshot(environment) == before


@pytest.mark.parametrize(
    "identifiers",
    [
        (2,),
        (0,),
        (-1,),
        (1, 2),
        (1, 1),
        (2, 3),
    ],
)
def test_malformed_claim_storage_rejected(
    environment,
    claims,
    identifiers,
):

    pending_claim(environment)

    journal = environment["journal"]

    with journal._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        ciphertext = connection.execute(
            """
            SELECT encrypted_data
            FROM execution_claims
            WHERE id = 1
            """
        ).fetchone()[0]

        # Simulate damaged storage with missing
        # singleton and primary-key constraints.

        connection.execute(
            "DROP TABLE execution_claims"
        )

        connection.execute(
            """
            CREATE TABLE execution_claims (
                id INTEGER,
                encrypted_data BLOB NOT NULL
            )
            """
        )

        connection.executemany(
            """
            INSERT INTO execution_claims (
                id,
                encrypted_data
            )
            VALUES (?, ?)
            """,
            [
                (identifier, ciphertext)
                for identifier in identifiers
            ],
        )

    before = snapshot(environment)

    with pytest.raises(
        ExecutionClaimError,
        match="Invalid persistent execution claim storage",
    ):

        claims.inspect()

    assert snapshot(environment) == before


@pytest.mark.parametrize(
    "challenge",
    [
        ChallengeType.TOTP,
        ChallengeType.SMS,
        ChallengeType.EMAIL,
        ChallengeType.CAPTCHA,
    ],
)
def test_pending_intervention_blocks_claim_admission(
    environment,
    claims,
    challenge,
):

    _, task = pending_claim(
        environment
    )

    create_legacy_intervention(
        environment,
        task,
        challenge,
    )

    # Simulate inconsistent task metadata:
    # a pending task with an unresolved intervention.

    set_legacy_state(
        environment,
        task.id,
        RotationState.PENDING,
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
            ExecutionClaimError,
            match="Authentication intervention requires reconciliation",
        ):

            claims.acquire(
                lease,
                task.id,
            )

    assert snapshot(environment) == before

    assert claims.inspect() is None


def test_corrupted_intervention_blocks_claim_admission(
    environment,
    claims,
):

    _, task = pending_claim(
        environment
    )

    intervention = create_legacy_intervention(
        environment,
        task,
        ChallengeType.TOTP,
    )

    set_legacy_state(
        environment,
        task.id,
        RotationState.PENDING,
    )

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            "DELETE FROM execution_claims"
        )

        connection.execute(
            """
            UPDATE authentication_interventions
            SET encrypted_data = ?
            WHERE id = ?
            """,
            (
                b"invalid",
                intervention.id,
            ),
        )

    before = snapshot(environment)

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ) as lease:

        with pytest.raises(
            ExecutionClaimError,
            match="Authentication intervention requires reconciliation",
        ):

            claims.acquire(
                lease,
                task.id,
            )

    assert snapshot(environment) == before


def test_malformed_claim_blocks_initialization(
    environment,
    claims,
):

    pending_claim(environment)

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            """
            UPDATE execution_claims
            SET encrypted_data = ?
            WHERE id = 1
            """,
            (b"invalid",),
        )

    before = snapshot(environment)

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ) as lease:

        with pytest.raises(
            ExecutionClaimError
        ):

            claims.initialize(lease)

    assert snapshot(environment) == before
