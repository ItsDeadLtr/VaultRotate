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

from vaultrotate.core.rotation import RotationState

from vaultrotate.storage import (
    lifecycle_transaction,
    persistent_rotation_commit,
)

from vaultrotate.storage.rotation_commit import (
    RotationCommitError,
)

from vaultrotate.storage.claim_resolution_history import (
    ClaimResolutionOutcome,
    read_resolution,
)


@pytest.fixture
def verified_task(
    environment,
    owned_task,
    monkeypatch,
):

    task, lease, claim, claims = owned_task

    # Reuse the existing test-only authorization
    # for reserved dummy domains.

    monkeypatch.setattr(
        persistent_rotation_commit,
        "require_stored_account_allowed",
        lifecycle_transaction.require_stored_account_allowed,
    )

    protected = environment["protected"]

    protected.stage_replacement(
        task.id,
        REPLACEMENT,
        lease=lease,
    )

    protected.prepare_website_change(
        task.id,
        lease=lease,
    )

    protected.confirm_website_changed(
        task.id,
        lease=lease,
    )

    verified = protected.confirm_password_verified(
        task.id,
        lease=lease,
    )

    assert verified.state == RotationState.VERIFIED

    yield verified, lease, claim, claims


def read_history(environment, claim):

    journal = environment["journal"]

    with journal._connection() as connection:

        connection.execute("BEGIN")

        return read_resolution(
            connection,
            journal._require_key(),
            claim.execution_id,
        )


def test_atomic_completion(
    environment,
    verified_task,
):

    task, lease, claim, claims = verified_task

    result = environment["committer"].finalize(
        task.id,
        lease=lease,
    )

    assert result.state == RotationState.COMPLETED

    assert claims.inspect() is None

    assert environment["journal"].count() == 0

    credential = environment["store"].get(
        task.account_id
    )

    assert (
        credential.password.get_secret_value()
        == REPLACEMENT
    )

    history = read_history(
        environment,
        claim,
    )

    assert history is not None

    assert history.execution_id == claim.execution_id

    assert history.task_id == task.id

    assert history.account_id == task.account_id

    assert history.resulting_state == (
        RotationState.COMPLETED
    )

    assert history.outcome == (
        ClaimResolutionOutcome.COMPLETED_PRESERVED
    )


def test_finalization_requires_explicit_lease(
    environment,
    verified_task,
):

    task, _, _, _ = verified_task

    before = snapshot(environment)

    with pytest.raises(TypeError):

        environment["committer"].finalize(
            task.id
        )

    assert snapshot(environment) == before


def test_invalid_lease_preserves_recovery(
    environment,
    verified_task,
):

    task, _, claim, claims = verified_task

    before = snapshot(environment)

    with pytest.raises(RotationCommitError):

        environment["committer"].finalize(
            task.id,
            lease=None,
        )

    assert snapshot(environment) == before

    assert claims.inspect() == claim

    assert environment["journal"].count() == 1


def test_missing_claim_blocks_finalization(
    environment,
    verified_task,
):

    task, lease, _, _ = verified_task

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            "DELETE FROM execution_claims"
        )

    before = snapshot(environment)

    with pytest.raises(RotationCommitError):

        environment["committer"].finalize(
            task.id,
            lease=lease,
        )

    assert snapshot(environment) == before

    assert environment["journal"].count() == 1


@pytest.mark.parametrize(
    "operation,table",
    [
        ("UPDATE", "credentials"),
        ("DELETE", "recovery_journal"),
        ("UPDATE", "rotation_tasks"),
        ("DELETE", "execution_claims"),
        ("INSERT", "claim_resolution_history"),
    ],
)
def test_completion_failure_rolls_back_everything(
    environment,
    verified_task,
    operation,
    table,
):

    task, lease, claim, claims = verified_task

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            f"""
            CREATE TRIGGER block_completion
            BEFORE {operation} ON {table}
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Simulated completion failure'
                );
            END
            """
        )

    before = snapshot(environment)

    with pytest.raises(RotationCommitError):

        environment["committer"].finalize(
            task.id,
            lease=lease,
        )

    assert snapshot(environment) == before

    assert claims.inspect() == claim

    assert environment["journal"].count() == 1

    assert read_history(
        environment,
        claim,
    ) is None

    assert (
        environment["queue"].get(task.id).state
        == RotationState.VERIFIED
    )


def test_finalization_cannot_be_replayed(
    environment,
    verified_task,
):

    task, lease, claim, claims = verified_task

    environment["committer"].finalize(
        task.id,
        lease=lease,
    )

    before = snapshot(environment)

    with pytest.raises(
        RotationCommitError,
        match="already been finalized",
    ):

        environment["committer"].finalize(
            task.id,
            lease=lease,
        )

    assert snapshot(environment) == before

    assert claims.inspect() is None

    assert read_history(
        environment,
        claim,
    ) is not None


def test_failed_completion_can_retry(
    environment,
    verified_task,
):

    task, lease, claim, claims = verified_task

    journal = environment["journal"]

    with journal._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            """
            CREATE TRIGGER block_claim_removal
            BEFORE DELETE ON execution_claims
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Simulated removal failure'
                );
            END
            """
        )

    before = snapshot(environment)

    with pytest.raises(RotationCommitError):

        environment["committer"].finalize(
            task.id,
            lease=lease,
        )

    assert snapshot(environment) == before

    with journal._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            "DROP TRIGGER block_claim_removal"
        )

    result = environment["committer"].finalize(
        task.id,
        lease=lease,
    )

    assert result.state == RotationState.COMPLETED

    assert claims.inspect() is None

    assert environment["journal"].count() == 0

    assert read_history(
        environment,
        claim,
    ) is not None
