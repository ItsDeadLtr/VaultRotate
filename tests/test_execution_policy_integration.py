from unittest.mock import Mock

import pytest

from test_batch_rotation import environment

from test_queue_policy_filtering import (
    create_account,
    insert_legacy_task,
    PASSWORD,
    REPLACEMENT,
)

from vaultrotate.core.account_classification import (
    AccountCategory,
)

from vaultrotate.core.adapter_result import (
    AdapterResult,
)

from vaultrotate.core.rotation_scheduler import (
    RotationScheduler,
    SchedulerStatus,
)

from vaultrotate.core.rotation_executor import (
    ProtectedRotationExecutor,
    ExecutionStatus,
    ChangeOutcome,
)

from vaultrotate.core.batch_rotation import (
    BatchRotationEngine,
    BatchStatus,
)


RESTRICTED_URLS = (
    "https://chase.com",
    "https://irs.gov",
    "https://ssa.gov",
    "https://psecu.com",
    "https://paypal.com",
    "https://coinbase.com",
    "https://mychart.com",
    "https://bitwarden.com",
    "https://id.me",
    "https://agency.gov.uk",
    "https://agency.mil",
)


def build_controllers(environment):

    authentication = Mock(
        return_value=AdapterResult.authenticated()
    )

    change = Mock(
        return_value=ChangeOutcome.CHANGED
    )

    verification = Mock(
        return_value=True
    )

    generation = Mock(
        return_value=REPLACEMENT
    )

    scheduler = RotationScheduler(
        environment["queue"],
        environment["deferral"],
        environment["reconciler"],
        authentication,
    )

    executor = ProtectedRotationExecutor(
        environment["queue"],
        environment["versions"],
        environment["protected"],
        environment["committer"],
        change,
        verification,
        password_factory=generation,
    )

    batch = BatchRotationEngine(
        scheduler,
        executor,
        environment["versions"],
    )

    return {
        "scheduler": scheduler,
        "executor": executor,
        "batch": batch,
        "authentication": authentication,
        "change": change,
        "verification": verification,
        "generation": generation,
    }


def assert_no_automation(controllers):

    controllers[
        "authentication"
    ].assert_not_called()

    controllers[
        "generation"
    ].assert_not_called()

    controllers[
        "change"
    ].assert_not_called()

    controllers[
        "verification"
    ].assert_not_called()


@pytest.mark.parametrize(
    "url",
    RESTRICTED_URLS,
)
def test_scheduler_never_authenticates_restricted_account(
    environment,
    url,
):

    credential = create_account(
        environment,
        url,
    )

    task = insert_legacy_task(
        environment,
        credential,
    )

    controllers = build_controllers(
        environment
    )

    report = controllers["scheduler"].run()

    assert (
        report.status
        == SchedulerStatus.QUEUE_EXHAUSTED
    )

    assert report.attempted == 0

    assert_no_automation(controllers)

    assert environment["queue"].get(task.id) == task


@pytest.mark.parametrize(
    "url",
    RESTRICTED_URLS,
)
def test_scheduler_rechecks_policy_after_selection(
    environment,
    monkeypatch,
    url,
):

    credential = create_account(
        environment,
        url,
    )

    task = insert_legacy_task(
        environment,
        credential,
    )

    # Simulate stale or incorrect queue selection.
    # The scheduler must independently deny access.

    monkeypatch.setattr(
        environment["queue"],
        "next_pending",
        lambda: task,
    )

    controllers = build_controllers(
        environment
    )

    report = controllers["scheduler"].run()

    assert (
        report.status
        == SchedulerStatus.SAFETY_STOP
    )

    assert_no_automation(controllers)

    assert environment["queue"].get(task.id) == task


@pytest.mark.parametrize(
    "url",
    RESTRICTED_URLS,
)
def test_direct_executor_invocation_is_blocked(
    environment,
    url,
):

    credential = create_account(
        environment,
        url,
    )

    task = insert_legacy_task(
        environment,
        credential,
    )

    environment["versions"].bind(task.id)

    controllers = build_controllers(
        environment
    )

    report = controllers["executor"].execute(
        task.id
    )

    assert (
        report.status
        == ExecutionStatus.SAFETY_STOP
    )

    assert_no_automation(controllers)

    assert environment["journal"].count() == 0

    assert environment["queue"].get(task.id) == task


@pytest.mark.parametrize(
    "url",
    RESTRICTED_URLS,
)
def test_batch_engine_skips_restricted_accounts(
    environment,
    url,
):

    credential = create_account(
        environment,
        url,
    )

    task = insert_legacy_task(
        environment,
        credential,
    )

    controllers = build_controllers(
        environment
    )

    report = controllers["batch"].run()

    assert report.status == BatchStatus.COMPLETED

    assert report.attempted == 0

    assert report.completed == 0

    assert_no_automation(controllers)

    assert environment["queue"].get(task.id) == task


def test_batch_rechecks_policy_after_selection(
    environment,
    monkeypatch,
):

    credential = create_account(
        environment,
        "https://chase.com",
    )

    task = insert_legacy_task(
        environment,
        credential,
    )

    monkeypatch.setattr(
        environment["queue"],
        "next_pending",
        lambda: task,
    )

    controllers = build_controllers(
        environment
    )

    report = controllers["batch"].run()

    assert report.status == BatchStatus.SAFETY_STOP

    assert_no_automation(controllers)

    assert (
        environment["versions"].get(task.id)
        is None
    )


@pytest.mark.parametrize(
    "url, category, manual_only",
    [
        (
            "https://example.com",
            AccountCategory.UNKNOWN,
            False,
        ),
        (
            "https://example.com",
            AccountCategory.GENERAL,
            False,
        ),
        (
            "https://example.com",
            AccountCategory.GENERAL,
            True,
        ),
        (
            "https://example.com",
            AccountCategory.BANKING,
            False,
        ),
        (
            "https://example.invalid",
            AccountCategory.GENERAL,
            False,
        ),
    ],
)
def test_executor_denies_other_manual_only_accounts(
    environment,
    url,
    category,
    manual_only,
):

    credential = create_account(
        environment,
        url,
        category=category,
        manual_only=manual_only,
    )

    task = insert_legacy_task(
        environment,
        credential,
    )

    environment["versions"].bind(task.id)

    controllers = build_controllers(
        environment
    )

    report = controllers["executor"].execute(
        task.id
    )

    assert (
        report.status
        == ExecutionStatus.SAFETY_STOP
    )

    assert_no_automation(controllers)


def test_denial_preserves_original_password(
    environment,
):

    credential = create_account(
        environment,
        "https://chase.com",
    )

    task = insert_legacy_task(
        environment,
        credential,
    )

    environment["versions"].bind(task.id)

    controllers = build_controllers(
        environment
    )

    controllers["executor"].execute(task.id)

    stored = environment["store"].get(
        credential.id
    )

    assert (
        stored.password.get_secret_value()
        == PASSWORD
    )

    assert_no_automation(controllers)


def test_batch_preserves_existing_recovery(
    environment,
):

    credential = create_account(
        environment,
        "https://chase.com",
    )

    task = insert_legacy_task(
        environment,
        credential,
    )

    environment["journal"].stage(
        task.id,
        task.account_id,
        REPLACEMENT,
    )

    controllers = build_controllers(
        environment
    )

    report = controllers["batch"].run()

    assert (
        report.status
        == BatchStatus.RECOVERY_REQUIRED
    )

    assert_no_automation(controllers)

    recovery = environment["journal"].get(
        task.id
    )

    assert (
        recovery.replacement_password
        .get_secret_value()
        == REPLACEMENT
    )


def test_restricted_execution_report_excludes_passwords(
    environment,
):

    credential = create_account(
        environment,
        "https://chase.com",
    )

    task = insert_legacy_task(
        environment,
        credential,
    )

    environment["versions"].bind(task.id)

    controllers = build_controllers(
        environment
    )

    report = controllers["executor"].execute(
        task.id
    )

    assert PASSWORD not in repr(report)

    assert REPLACEMENT not in repr(report)
