import pytest

from vaultrotate.core.models import Credential

from vaultrotate.core.rotation import (
    RotationState,
    RotationTransitionError,
)

from vaultrotate.core.rotation_queue import (
    RotationQueue,
    RotationQueueError,
)

from vaultrotate.security.security_analysis import (
    analyze_credentials,
)


@pytest.fixture
def queue():
    return RotationQueue()


def credential(name, password):
    return Credential(
        name=name,
        url=f"https://{name.lower()}.example.invalid",
        username="dummy-user",
        password=password,
    )


def test_empty_queue(queue):
    assert len(queue) == 0
    assert queue.list_tasks() == ()
    assert queue.next_pending() is None


def test_add_task(queue):
    task = queue.add("account-one", 80)

    assert len(queue) == 1
    assert task.state == RotationState.PENDING


def test_get_task(queue):
    task = queue.add("account-one", 80)

    assert queue.get(task.id) == task


def test_missing_task(queue):
    assert queue.get("missing") is None


def test_duplicate_prevention(queue):
    queue.add("account-one", 80)

    with pytest.raises(RotationQueueError):
        queue.add("account-one", 90)


def test_multiple_accounts(queue):
    queue.add("account-one", 80)
    queue.add("account-two", 60)

    assert len(queue) == 2


def test_risk_ordering(queue):
    queue.add("low", 25)
    queue.add("critical", 100)
    queue.add("high", 70)

    assert [
        task.risk_score
        for task in queue.list_tasks()
    ] == [100, 70, 25]


def test_next_pending(queue):
    queue.add("low", 25)
    critical = queue.add("critical", 100)

    assert queue.next_pending() == critical


def test_advance_task(queue):
    task = queue.add("account-one", 80)

    updated = queue.advance(
        task.id,
        RotationState.GENERATED,
    )

    assert updated.state == RotationState.GENERATED
    assert queue.get(task.id) == updated


def test_invalid_transition(queue):
    task = queue.add("account-one", 80)

    with pytest.raises(RotationTransitionError):
        queue.advance(
            task.id,
            RotationState.VERIFIED,
        )

    assert queue.get(task.id) == task


def test_pending_excludes_active(queue):
    task = queue.add("account-one", 80)

    queue.advance(
        task.id,
        RotationState.GENERATED,
    )

    assert queue.pending_tasks() == ()


def test_cancel_task(queue):
    task = queue.add("account-one", 80)

    result = queue.cancel(task.id)

    assert result.state == RotationState.CANCELLED


def test_retry_cancelled_account(queue):
    task = queue.add("account-one", 80)

    queue.cancel(task.id)

    replacement = queue.add("account-one", 80)

    assert replacement.id != task.id
    assert len(queue) == 2


def test_fail_task(queue):
    task = queue.add("account-one", 80)

    result = queue.fail(task.id)

    assert result.state == RotationState.FAILED


def test_recovery_required(queue):
    task = queue.add("account-one", 80)

    queue.advance(
        task.id,
        RotationState.GENERATED,
    )

    result = queue.fail(
        task.id,
        website_change_uncertain=True,
    )

    assert result.needs_recovery


def test_recovery_blocks_duplicate(queue):
    task = queue.add("account-one", 80)

    queue.advance(
        task.id,
        RotationState.GENERATED,
    )

    queue.fail(
        task.id,
        website_change_uncertain=True,
    )

    with pytest.raises(RotationQueueError):
        queue.add("account-one", 100)


def test_remove_terminal_task(queue):
    task = queue.add("account-one", 80)

    queue.cancel(task.id)
    queue.remove(task.id)

    assert len(queue) == 0


def test_cannot_remove_active_task(queue):
    task = queue.add("account-one", 80)

    with pytest.raises(RotationQueueError):
        queue.remove(task.id)


def test_clear_terminal_tasks(queue):
    first = queue.add("first", 80)
    queue.add("second", 60)

    queue.cancel(first.id)

    assert queue.clear_terminal() == 1
    assert len(queue) == 1


def test_statistics(queue):
    first = queue.add("first", 100)
    second = queue.add("second", 70)
    queue.add("third", 30)

    queue.advance(
        first.id,
        RotationState.GENERATED,
    )

    queue.cancel(second.id)

    stats = queue.statistics()

    assert stats.total == 3
    assert stats.pending == 1
    assert stats.in_progress == 1
    assert stats.cancelled == 1


def test_populate_from_report(queue):
    report = analyze_credentials([
        credential("Mail", "password"),
        credential(
            "Cloud",
            "K7!vQ2#xR9@mL4$zT8&nW6",
        ),
    ])

    added = queue.populate_from_report(report)

    assert len(added) == 1
    assert len(queue) == 1


def test_population_duplicate_prevention(queue):
    report = analyze_credentials([
        credential("Mail", "password"),
    ])

    first = queue.populate_from_report(report)
    second = queue.populate_from_report(report)

    assert len(first) == 1
    assert second == ()
    assert len(queue) == 1


def test_missing_task_cannot_advance(queue):
    with pytest.raises(RotationQueueError):
        queue.advance(
            "missing",
            RotationState.GENERATED,
        )


def test_complete_task(queue):
    task = queue.add("account-one", 100)

    for state in [
        RotationState.GENERATED,
        RotationState.CHANGED,
        RotationState.VERIFIED,
        RotationState.SAVED,
        RotationState.COMPLETED,
    ]:
        queue.advance(task.id, state)

    assert queue.statistics().completed == 1
    assert queue.active_for_account("account-one") is None


def test_recovery_cannot_be_removed(queue):
    task = queue.add("account-one", 100)

    queue.advance(
        task.id,
        RotationState.GENERATED,
    )

    queue.fail(
        task.id,
        website_change_uncertain=True,
    )

    with pytest.raises(RotationQueueError):
        queue.remove(task.id)

    assert queue.clear_terminal() == 0
