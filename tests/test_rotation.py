import pytest

from vaultrotate.core.rotation import (
    RotationState,
    RotationTransitionError,
    create_rotation_task,
    transition,
    cancel_rotation,
    fail_rotation,
)


def task():
    return create_rotation_task(
        account_id="dummy-account",
        risk_score=100,
    )


def generated():
    return transition(
        task(),
        RotationState.GENERATED,
    )


def changed():
    return transition(
        generated(),
        RotationState.CHANGED,
    )


def verified():
    return transition(
        changed(),
        RotationState.VERIFIED,
    )


def test_create_rotation():
    result = task()

    assert result.account_id == "dummy-account"
    assert result.risk_score == 100
    assert result.state == RotationState.PENDING
    assert not result.is_terminal


def test_unique_task_ids():
    assert task().id != task().id


@pytest.mark.parametrize(
    "account_id",
    ["", " ", None],
)
def test_invalid_account_id(account_id):
    with pytest.raises(ValueError):
        create_rotation_task(account_id, 50)


@pytest.mark.parametrize(
    "score",
    [-1, 101, 1.5, True],
)
def test_invalid_risk_score(score):
    with pytest.raises(ValueError):
        create_rotation_task("dummy", score)


def test_complete_rotation():
    current = task()

    states = [
        RotationState.GENERATED,
        RotationState.CHANGED,
        RotationState.VERIFIED,
        RotationState.SAVED,
        RotationState.COMPLETED,
    ]

    for state in states:
        current = transition(current, state)

    assert current.state == RotationState.COMPLETED
    assert current.is_terminal


def test_cannot_skip_generation():
    with pytest.raises(RotationTransitionError):
        transition(
            task(),
            RotationState.CHANGED,
        )


def test_cannot_skip_verification():
    with pytest.raises(RotationTransitionError):
        transition(
            changed(),
            RotationState.SAVED,
        )


def test_cannot_skip_vault_update():
    with pytest.raises(RotationTransitionError):
        transition(
            verified(),
            RotationState.COMPLETED,
        )


def test_cancel_pending():
    result = cancel_rotation(task())

    assert result.state == RotationState.CANCELLED
    assert result.is_terminal


def test_cancel_generated():
    result = cancel_rotation(generated())

    assert result.state == RotationState.CANCELLED


def test_cancel_after_website_change():
    result = cancel_rotation(changed())

    assert result.needs_recovery
    assert not result.is_terminal


def test_cancel_after_verification():
    result = cancel_rotation(verified())

    assert result.needs_recovery


def test_failure_before_generation():
    result = fail_rotation(task())

    assert result.state == RotationState.FAILED


def test_failure_after_generation():
    result = fail_rotation(generated())

    assert result.state == RotationState.FAILED


def test_uncertain_website_change():
    result = fail_rotation(
        generated(),
        website_change_uncertain=True,
    )

    assert result.needs_recovery


def test_failure_after_website_change():
    result = fail_rotation(changed())

    assert result.needs_recovery


def test_failure_after_verification():
    result = fail_rotation(verified())

    assert result.needs_recovery


def test_recover_rotation():
    recovery = fail_rotation(changed())

    result = transition(
        recovery,
        RotationState.VERIFIED,
    )

    assert result.state == RotationState.VERIFIED


def test_terminal_state_cannot_restart():
    cancelled = cancel_rotation(task())

    with pytest.raises(RotationTransitionError):
        transition(
            cancelled,
            RotationState.GENERATED,
        )


def test_original_task_unchanged():
    original = task()

    updated = transition(
        original,
        RotationState.GENERATED,
    )

    assert original.state == RotationState.PENDING
    assert updated.state == RotationState.GENERATED
    assert original.id == updated.id


def test_timestamps():
    original = task()

    updated = transition(
        original,
        RotationState.GENERATED,
    )

    assert original.created_at == updated.created_at
    assert updated.updated_at >= original.updated_at


def test_invalid_state():
    with pytest.raises(RotationTransitionError):
        transition(task(), "Invalid")


def test_cancellation_availability():
    assert task().can_cancel
    assert generated().can_cancel
    assert not changed().can_cancel


def test_cannot_cancel_saved_rotation():
    saved = transition(
        verified(),
        RotationState.SAVED,
    )

    with pytest.raises(RotationTransitionError):
        cancel_rotation(saved)
