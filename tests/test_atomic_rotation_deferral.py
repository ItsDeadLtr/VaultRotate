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

from vaultrotate.core import rotation_deferral

from vaultrotate.core.rotation import RotationState

from vaultrotate.core.rotation_deferral import (
    RotationDeferralError,
)

from vaultrotate.core.authentication_challenge import (
    ChallengeType,
    ChallengeStage,
    RotationMode,
)

from vaultrotate.storage import lifecycle_transaction

from vaultrotate.storage.claim_resolution_history import (
    ClaimResolutionOutcome,
    read_resolution,
)


@pytest.fixture
def authorized_task(owned_task, monkeypatch):

    monkeypatch.setattr(
        rotation_deferral,
        "require_stored_account_allowed",
        lifecycle_transaction.require_stored_account_allowed,
    )

    return owned_task


def defer(environment, task, lease, challenge):

    return environment["deferral"].defer(
        task.id,
        challenge,
        ChallengeStage.LOGIN,
        RotationMode.UNATTENDED,
        lease=lease,
    )


def history_for(environment, claim):

    journal = environment["journal"]

    with journal._connection() as connection:

        connection.execute("BEGIN")

        return read_resolution(
            connection,
            journal._require_key(),
            claim.execution_id,
        )


@pytest.mark.parametrize(
    "challenge",
    [
        ChallengeType.TOTP,
        ChallengeType.SMS,
        ChallengeType.EMAIL,
        ChallengeType.PUSH,
        ChallengeType.SECURITY_KEY,
        ChallengeType.PASSKEY,
        ChallengeType.CAPTCHA,
    ],
)
def test_atomic_deferral(
    environment,
    authorized_task,
    challenge,
):

    task, lease, claim, claims = authorized_task

    original = environment["store"].get(
        task.account_id
    )

    intervention = defer(
        environment,
        task,
        lease,
        challenge,
    )

    assert intervention.is_pending
    assert intervention.is_deferred

    assert (
        environment["queue"].get(task.id).state
        == RotationState.DEFERRED
    )

    assert claims.inspect() is None

    assert environment["journal"].count() == 0

    assert (
        environment["store"].get(task.account_id)
        == original
    )

    history = history_for(
        environment,
        claim,
    )

    assert history is not None

    assert history.execution_id == claim.execution_id

    assert history.task_id == task.id

    assert history.account_id == task.account_id

    assert (
        history.outcome
        == ClaimResolutionOutcome.DEFERRED_PRESERVED
    )

    assert (
        history.resulting_state
        == RotationState.DEFERRED
    )


def test_missing_lease_rejected(
    environment,
    authorized_task,
):

    task, _, _, _ = authorized_task

    before = snapshot(environment)

    with pytest.raises(TypeError):

        environment["deferral"].defer(
            task.id,
            ChallengeType.TOTP,
            ChallengeStage.LOGIN,
            RotationMode.UNATTENDED,
        )

    assert snapshot(environment) == before


def test_invalid_lease_rejected(
    environment,
    authorized_task,
):

    task, _, claim, claims = authorized_task

    before = snapshot(environment)

    with pytest.raises(RotationDeferralError):

        defer(
            environment,
            task,
            None,
            ChallengeType.CAPTCHA,
        )

    assert snapshot(environment) == before

    assert claims.inspect() == claim


def test_missing_claim_rejected(
    environment,
    authorized_task,
):

    task, lease, _, _ = authorized_task

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            "DELETE FROM execution_claims"
        )

    before = snapshot(environment)

    with pytest.raises(RotationDeferralError):

        defer(
            environment,
            task,
            lease,
            ChallengeType.TOTP,
        )

    assert snapshot(environment) == before


def test_generated_password_prevents_deferral(
    environment,
    authorized_task,
):

    task, lease, claim, claims = authorized_task

    environment["protected"].stage_replacement(
        task.id,
        REPLACEMENT,
        lease=lease,
    )

    before = snapshot(environment)

    with pytest.raises(RotationDeferralError):

        defer(
            environment,
            task,
            lease,
            ChallengeType.TOTP,
        )

    assert snapshot(environment) == before

    assert claims.inspect() == claim

    assert environment["journal"].count() == 1


def test_submission_stage_prevents_deferral(
    environment,
    authorized_task,
):

    task, lease, claim, claims = authorized_task

    before = snapshot(environment)

    with pytest.raises(RotationDeferralError):

        environment["deferral"].defer(
            task.id,
            ChallengeType.CAPTCHA,
            ChallengeStage.CHANGE_SUBMISSION,
            RotationMode.UNATTENDED,
            lease=lease,
        )

    assert snapshot(environment) == before

    assert claims.inspect() == claim


@pytest.mark.parametrize(
    "operation,table",
    [
        ("INSERT", "authentication_interventions"),
        ("UPDATE", "rotation_tasks"),
        ("DELETE", "execution_claims"),
        ("INSERT", "claim_resolution_history"),
    ],
)
def test_atomic_deferral_rollback(
    environment,
    authorized_task,
    operation,
    table,
):

    task, lease, claim, claims = authorized_task

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            f"""
            CREATE TRIGGER block_deferral
            BEFORE {operation} ON {table}
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Simulated deferral failure'
                );
            END
            """
        )

    before = snapshot(environment)

    with pytest.raises(RotationDeferralError):

        defer(
            environment,
            task,
            lease,
            ChallengeType.CAPTCHA,
        )

    assert snapshot(environment) == before

    assert claims.inspect() == claim

    assert history_for(
        environment,
        claim,
    ) is None

    assert (
        environment["queue"].get(task.id).state
        == RotationState.PENDING
    )


def test_duplicate_deferral_rejected(
    environment,
    authorized_task,
):

    task, lease, claim, claims = authorized_task

    defer(
        environment,
        task,
        lease,
        ChallengeType.TOTP,
    )

    before = snapshot(environment)

    with pytest.raises(RotationDeferralError):

        defer(
            environment,
            task,
            lease,
            ChallengeType.CAPTCHA,
        )

    assert snapshot(environment) == before

    assert claims.inspect() is None

    assert history_for(
        environment,
        claim,
    ) is not None
