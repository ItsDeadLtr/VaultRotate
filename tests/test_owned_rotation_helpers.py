import pytest

from test_protected_lifecycle_ownership import (
    owned_task,
)

from test_batch_rotation import (
    environment,
    REPLACEMENT,
)

from test_manual_recovery_controller import (
    snapshot,
)

from vaultrotate.core.rotation import RotationState

from vaultrotate.core.protected_rotation import (
    ProtectedRotationError,
)

from vaultrotate.storage.execution_claim import (
    ExecutionClaimStore,
)


def test_claim_preserved_until_finalization(
    environment,
    owned_task,
):

    task, lease, claim, claims = owned_task

    protected = environment["protected"]

    protected.stage_replacement(
        task.id,
        REPLACEMENT,
        lease=lease,
    )

    assert claims.inspect() == claim

    protected.prepare_website_change(
        task.id,
        lease=lease,
    )

    assert claims.inspect() == claim

    protected.confirm_website_changed(
        task.id,
        lease=lease,
    )

    assert claims.inspect() == claim

    protected.confirm_password_verified(
        task.id,
        lease=lease,
    )

    assert claims.inspect() == claim

    assert environment["journal"].count() == 1

    assert (
        environment["queue"].get(task.id).state
        == RotationState.VERIFIED
    )


def test_duplicate_staging_preserves_claim(
    environment,
    owned_task,
):

    task, lease, claim, claims = owned_task

    protected = environment["protected"]

    protected.stage_replacement(
        task.id,
        REPLACEMENT,
        lease=lease,
    )

    before = snapshot(environment)

    with pytest.raises(ProtectedRotationError):

        protected.stage_replacement(
            task.id,
            "Different-Dummy-Replacement!2026",
            lease=lease,
        )

    assert snapshot(environment) == before

    assert claims.inspect() == claim


def test_unprepared_confirmation_preserves_claim(
    environment,
    owned_task,
):

    task, lease, claim, claims = owned_task

    protected = environment["protected"]

    protected.stage_replacement(
        task.id,
        REPLACEMENT,
        lease=lease,
    )

    before = snapshot(environment)

    with pytest.raises(ProtectedRotationError):

        protected.confirm_website_changed(
            task.id,
            lease=lease,
        )

    assert snapshot(environment) == before

    assert claims.inspect() == claim


def test_wrong_task_cannot_use_existing_claim(
    environment,
    owned_task,
):

    _, lease, claim, claims = owned_task

    before = snapshot(environment)

    with pytest.raises(ProtectedRotationError):

        environment["protected"].stage_replacement(
            "nonexistent-task",
            REPLACEMENT,
            lease=lease,
        )

    assert snapshot(environment) == before

    assert claims.inspect() == claim


def test_verified_rotation_cannot_be_staged_again(
    environment,
    owned_task,
):

    task, lease, claim, claims = owned_task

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

    protected.confirm_password_verified(
        task.id,
        lease=lease,
    )

    before = snapshot(environment)

    with pytest.raises(ProtectedRotationError):

        protected.stage_replacement(
            task.id,
            REPLACEMENT,
            lease=lease,
        )

    assert snapshot(environment) == before

    assert claims.inspect() == claim
