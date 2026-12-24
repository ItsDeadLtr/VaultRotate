from owned_rotation_helpers import defer_owned

from vaultrotate.storage.rotation_version import (
    RotationVersionStore,
)

from vaultrotate.core.rotation_scheduler import SchedulerError

import sqlite3

import pytest

from vaultrotate.core.models import Credential

from vaultrotate.core.rotation import RotationState

from vaultrotate.core.rotation_queue import (
    RotationQueueError,
)

from vaultrotate.core.authentication_challenge import (
    ChallengeType,
    ChallengeStage,
    RotationMode,
)

from vaultrotate.core.adapter_result import (
    AdapterOutcome,
    AdapterResult,
    AdapterResultError,
)

from vaultrotate.core.persistent_rotation_queue import (
    PersistentRotationQueue,
)

from vaultrotate.core.rotation_deferral import (
    RotationDeferralController,
)

from vaultrotate.core.rotation_scheduler import (
    RotationScheduler,
    SchedulerStatus,
    SchedulerEventType,
    SchedulerError,
)

from vaultrotate.storage.vault import Vault
from vaultrotate.storage.credentials import CredentialStore

from vaultrotate.storage.recovery_journal import (
    RecoveryJournal,
)

from vaultrotate.storage.rotation_repository import (
    RotationRepository,
)

from vaultrotate.storage.intervention_repository import (
    InterventionRepository,
)

from vaultrotate.storage.recovery_reconciliation import (
    RecoveryReconciler,
)


MASTER = "Dummy-Master-Password!2026"
PASSWORD = "Dummy-Account-Password!2026"


@pytest.fixture
def environment(tmp_path):

    path = tmp_path / "vault.db"

    vault = Vault(path)
    vault.create(MASTER)

    store = CredentialStore(vault)

    journal = RecoveryJournal(vault, path)
    journal.initialize()

    repository = RotationRepository(journal)
    repository.initialize()

    versions = RotationVersionStore(
        journal,
        repository,
    )

    versions.initialize()


    queue = PersistentRotationQueue(repository)

    interventions = InterventionRepository(
        journal,
        repository,
    )

    interventions.initialize()

    deferral = RotationDeferralController(
        journal,
        repository,
        interventions,
    )

    reconciler = RecoveryReconciler(
        journal,
        repository,
    )

    yield (
        vault,
        path,
        store,
        journal,
        queue,
        interventions,
        deferral,
        reconciler,
    )

    vault.lock()


def add_account(
    environment,
    name,
    risk=100,
):

    credential = Credential(
        name=name,
        url=f"https://{name}.example.invalid",
        username="dummy-user",
        password=PASSWORD,
    )

    environment[2].add(credential)

    return environment[4].add(
        credential.id,
        risk,
    )


def make_scheduler(environment, adapter):

    return RotationScheduler(
        environment[4],
        environment[6],
        environment[7],
        adapter,
    )


def test_authenticated_result():

    result = AdapterResult.authenticated()

    assert (
        result.outcome
        == AdapterOutcome.AUTHENTICATED
    )


def test_challenge_result():

    result = AdapterResult.challenge(
        ChallengeType.TOTP
    )

    assert result.challenge_type == ChallengeType.TOTP
    assert result.stage == ChallengeStage.LOGIN


def test_missing_challenge_metadata_rejected():

    with pytest.raises(AdapterResultError):

        AdapterResult(
            AdapterOutcome.CHALLENGE
        )


def test_unexpected_metadata_rejected():

    with pytest.raises(AdapterResultError):

        AdapterResult(
            AdapterOutcome.AUTHENTICATED,
            ChallengeType.TOTP,
        )


def test_empty_queue(environment):

    scheduler = make_scheduler(
        environment,
        lambda task: AdapterResult.authenticated(),
    )

    report = scheduler.run()

    assert report.status == SchedulerStatus.QUEUE_EXHAUSTED
    assert report.attempted == 0


def test_successful_authentication(environment):

    task = add_account(
        environment,
        "demo",
    )

    scheduler = make_scheduler(
        environment,
        lambda task: AdapterResult.authenticated(),
    )

    report = scheduler.run()

    assert report.status == SchedulerStatus.READY_FOR_ROTATION
    assert report.ready_task_id == task.id
    assert report.attempted == 1
    assert report.deferred == 0


def test_two_factor_skips_to_next_account(environment):

    first = add_account(
        environment,
        "first",
        100,
    )

    second = add_account(
        environment,
        "second",
        80,
    )

    visited = []

    def adapter(task):

        visited.append(task.id)

        if task.id == first.id:

            return AdapterResult.challenge(
                ChallengeType.TOTP
            )

        return AdapterResult.authenticated()

    report = make_scheduler(
        environment,
        adapter,
    ).run()

    assert visited == [first.id, second.id]

    assert report.attempted == 2
    assert report.deferred == 1

    assert report.ready_task_id == second.id

    assert (
        environment[4].get(first.id).state
        == RotationState.DEFERRED
    )

    assert environment[5].two_factor_count() == 1


@pytest.mark.parametrize(
    "challenge",
    [
        ChallengeType.TOTP,
        ChallengeType.SMS,
        ChallengeType.EMAIL,
        ChallengeType.PUSH,
        ChallengeType.CAPTCHA,
        ChallengeType.PASSKEY,
        ChallengeType.INVALID_CREDENTIALS,
        ChallengeType.ACCOUNT_LOCKED,
        ChallengeType.UNSUPPORTED_WEBSITE,
    ],
)
def test_unattended_defers_challenges(
    environment,
    challenge,
):

    task = add_account(
        environment,
        "demo",
    )

    scheduler = make_scheduler(
        environment,
        lambda task: AdapterResult.challenge(
            challenge
        ),
    )

    report = scheduler.run()

    assert report.status == SchedulerStatus.QUEUE_EXHAUSTED
    assert report.deferred == 1

    assert (
        environment[4].get(task.id).state
        == RotationState.DEFERRED
    )


def test_multiple_deferrals(environment):

    for index in range(3):

        add_account(
            environment,
            f"demo-{index}",
        )

    scheduler = make_scheduler(
        environment,
        lambda task: AdapterResult.challenge(
            ChallengeType.TOTP
        ),
    )

    report = scheduler.run()

    assert report.status == SchedulerStatus.QUEUE_EXHAUSTED
    assert report.attempted == 3
    assert report.deferred == 3

    assert environment[5].two_factor_count() == 3


def test_deferred_accounts_not_retried(environment):

    add_account(environment, "demo")

    scheduler = make_scheduler(
        environment,
        lambda task: AdapterResult.challenge(
            ChallengeType.TOTP
        ),
    )

    first = scheduler.run()
    second = scheduler.run()

    assert first.attempted == 1
    assert second.attempted == 0
    assert environment[5].pending_count() == 1


def test_attended_authentication_pauses(environment):

    task = add_account(
        environment,
        "demo",
    )

    scheduler = make_scheduler(
        environment,
        lambda task: AdapterResult.challenge(
            ChallengeType.TOTP
        ),
    )

    report = scheduler.run(
        mode=RotationMode.ATTENDED
    )

    assert report.status == SchedulerStatus.USER_INTERVENTION

    assert (
        environment[4].get(task.id).state
        == RotationState.PENDING
    )


def test_rate_limit_stops_batch(environment):

    first = add_account(environment, "first", 100)
    second = add_account(environment, "second", 80)

    scheduler = make_scheduler(
        environment,
        lambda task: AdapterResult.challenge(
            ChallengeType.RATE_LIMITED
        ),
    )

    report = scheduler.run()

    assert report.status == SchedulerStatus.RATE_LIMITED
    assert report.attempted == 1
    assert report.deferred == 1

    assert (
        environment[4].get(first.id).state
        == RotationState.DEFERRED
    )

    assert (
        environment[4].get(second.id).state
        == RotationState.PENDING
    )


@pytest.mark.parametrize(
    "stage",
    [
        ChallengeStage.CHANGE_SUBMISSION,
        ChallengeStage.POST_CHANGE,
        ChallengeStage.VERIFICATION,
        ChallengeStage.UNKNOWN,
    ],
)
def test_unsafe_stage_stops_batch(
    environment,
    stage,
):

    add_account(environment, "demo")

    scheduler = make_scheduler(
        environment,
        lambda task: AdapterResult.challenge(
            ChallengeType.TOTP,
            stage,
        ),
    )

    report = scheduler.run()

    assert report.status == SchedulerStatus.RECOVERY_REQUIRED
    assert report.deferred == 0


def test_adapter_error_stops_batch(environment):

    add_account(environment, "demo")

    scheduler = make_scheduler(
        environment,
        lambda task: AdapterResult.error(),
    )

    report = scheduler.run()

    assert report.status == SchedulerStatus.SAFETY_STOP


def test_uncertain_result_stops_batch(environment):

    add_account(environment, "demo")

    scheduler = make_scheduler(
        environment,
        lambda task: AdapterResult.uncertain(),
    )

    report = scheduler.run()

    assert report.status == SchedulerStatus.SAFETY_STOP


def test_adapter_exception_stops_batch(environment):

    add_account(environment, "demo")

    def adapter(task):

        raise RuntimeError(
            "Simulated adapter failure"
        )

    report = make_scheduler(
        environment,
        adapter,
    ).run()

    assert report.status == SchedulerStatus.SAFETY_STOP


def test_invalid_adapter_result(environment):

    add_account(environment, "demo")

    scheduler = make_scheduler(
        environment,
        lambda task: None,
    )

    report = scheduler.run()

    assert report.status == SchedulerStatus.SAFETY_STOP


def test_batch_limit(environment):

    add_account(environment, "first")
    add_account(environment, "second")

    scheduler = make_scheduler(
        environment,
        lambda task: AdapterResult.challenge(
            ChallengeType.TOTP
        ),
    )

    report = scheduler.run(
        max_accounts=1
    )

    assert report.status == SchedulerStatus.LIMIT_REACHED
    assert report.attempted == 1
    assert report.deferred == 1


@pytest.mark.parametrize(
    "limit",
    [0, -1, True, 10001],
)
def test_invalid_batch_limit(
    environment,
    limit,
):

    scheduler = make_scheduler(
        environment,
        lambda task: AdapterResult.authenticated(),
    )

    with pytest.raises(SchedulerError):

        scheduler.run(
            max_accounts=limit
        )


def test_cancelled_before_processing(environment):

    add_account(environment, "demo")

    scheduler = make_scheduler(
        environment,
        lambda task: AdapterResult.authenticated(),
    )

    report = scheduler.run(
        cancellation_callback=lambda: True
    )

    assert report.status == SchedulerStatus.CANCELLED
    assert report.attempted == 0


def test_cancelled_after_adapter(environment):

    add_account(environment, "demo")

    cancelled = False

    def adapter(task):

        nonlocal cancelled

        cancelled = True

        return AdapterResult.authenticated()

    scheduler = make_scheduler(
        environment,
        adapter,
    )

    report = scheduler.run(
        cancellation_callback=lambda: cancelled
    )

    assert report.status == SchedulerStatus.CANCELLED
    assert report.ready_task_id is None


def test_recovery_issue_blocks_scheduler(environment):

    task = add_account(
        environment,
        "demo",
    )

    environment[3].stage(
        task.id,
        task.account_id,
        "Dummy-Replacement-Password!2026",
    )

    scheduler = make_scheduler(
        environment,
        lambda task: pytest.fail(
            "Adapter must not execute."
        ),
    )

    report = scheduler.run()

    assert report.status == SchedulerStatus.RECOVERY_REQUIRED
    assert report.attempted == 0


def test_corrupted_intervention_blocks_scheduler(
    environment,
):

    task = add_account(
        environment,
        "first",
    )

    defer_owned(
        environment[6],
        RotationVersionStore(
            environment[3],
            environment[4]._repository,
        ),
        task.id,
        ChallengeType.TOTP,
        ChallengeStage.LOGIN,
        RotationMode.UNATTENDED,
    )

    add_account(environment, "second")

    with sqlite3.connect(
        environment[1]
    ) as connection:

        connection.execute(
            """
            UPDATE authentication_interventions
            SET encrypted_data = ?
            """,
            (b"invalid",),
        )

    scheduler = make_scheduler(
        environment,
        lambda task: pytest.fail(
            "Adapter must not execute."
        ),
    )

    report = scheduler.run()

    assert report.status == SchedulerStatus.RECOVERY_REQUIRED
    assert report.attempted == 0


def test_original_password_preserved(environment):

    task = add_account(
        environment,
        "demo",
    )

    scheduler = make_scheduler(
        environment,
        lambda task: AdapterResult.challenge(
            ChallengeType.TOTP
        ),
    )

    scheduler.run()

    original = environment[2].get(
        task.account_id
    )

    assert (
        original.password.get_secret_value()
        == PASSWORD
    )


def test_report_contains_no_passwords(environment):

    add_account(environment, "demo")

    scheduler = make_scheduler(
        environment,
        lambda task: AdapterResult.challenge(
            ChallengeType.TOTP
        ),
    )

    report = scheduler.run()

    assert PASSWORD not in repr(report)
    assert MASTER not in repr(report)


def test_scheduler_events(environment):

    add_account(environment, "demo")

    scheduler = make_scheduler(
        environment,
        lambda task: AdapterResult.challenge(
            ChallengeType.TOTP
        ),
    )

    report = scheduler.run()

    assert [
        event.event_type
        for event in report.events
    ] == [
        SchedulerEventType.SELECTED,
        SchedulerEventType.DEFERRED,
    ]


def test_locked_vault_stops_scheduler(environment):

    add_account(environment, "demo")

    environment[0].lock()

    scheduler = make_scheduler(
        environment,
        lambda task: pytest.fail(
            "Adapter must not execute."
        ),
    )

    with pytest.raises(SchedulerError, match="Vault must be unlocked"):
        scheduler.run()



def test_changed_task_stops_scheduler(environment):

    task = add_account(
        environment,
        "demo",
    )

    def adapter(selected):

        environment[4].cancel(
            selected.id
        )

        return AdapterResult.authenticated()

    report = make_scheduler(
        environment,
        adapter,
    ).run()

    assert report.status == SchedulerStatus.SAFETY_STOP
    assert report.ready_task_id is None
