import sqlite3

import pytest

from vaultrotate.core.models import Credential
from vaultrotate.core.rotation import RotationState

from vaultrotate.core.authentication_challenge import (
    ChallengeType,
    RotationMode,
)

from vaultrotate.core.adapter_result import (
    AdapterResult,
)

from vaultrotate.core.persistent_rotation_queue import (
    PersistentRotationQueue,
)

from vaultrotate.core.rotation_deferral import (
    RotationDeferralController,
)

from vaultrotate.core.rotation_scheduler import (
    RotationScheduler,
)

from vaultrotate.core.protected_rotation import (
    ProtectedRotation,
)

from vaultrotate.core.rotation_executor import (
    ProtectedRotationExecutor,
    ChangeOutcome,
)

from vaultrotate.core.batch_rotation import (
    BatchRotationEngine,
    BatchRotationError,
    BatchStatus,
)

from vaultrotate.storage.vault import Vault
from vaultrotate.storage.credentials import CredentialStore

from vaultrotate.storage.recovery_journal import (
    RecoveryJournal,
)

from vaultrotate.storage.rotation_repository import (
    RotationRepository,
)

from vaultrotate.storage.rotation_version import (
    RotationVersionStore,
)

from vaultrotate.storage.intervention_repository import (
    InterventionRepository,
)

from vaultrotate.storage.recovery_reconciliation import (
    RecoveryReconciler,
)

from vaultrotate.storage.persistent_rotation_commit import (
    PersistentRotationCommitter,
)


MASTER = "Dummy-Master-Password!2026"
ORIGINAL = "Dummy-Original-Password!2026"
REPLACEMENT = "Dummy-Replacement-Password!2026"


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

    queue = PersistentRotationQueue(repository)

    versions = RotationVersionStore(
        journal,
        repository,
    )

    versions.initialize()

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

    protected = ProtectedRotation(
        journal,
        repository,
        versions,
    )

    committer = PersistentRotationCommitter(
        journal,
        repository,
        versions,
    )

    yield {
        "vault": vault,
        "path": path,
        "store": store,
        "journal": journal,
        "queue": queue,
        "versions": versions,
        "interventions": interventions,
        "deferral": deferral,
        "reconciler": reconciler,
        "protected": protected,
        "committer": committer,
    }

    vault.lock()


def add_account(environment, name, risk=100):

    credential = Credential(
        name=name,
        url=f"https://{name}.example.invalid",
        username="dummy-user",
        password=ORIGINAL,
    )

    environment["store"].add(credential)

    return environment["queue"].add(
        credential.id,
        risk,
    )


def make_batch(
    environment,
    authentication=None,
    change=None,
    verify=None,
):

    if authentication is None:

        authentication = (
            lambda task:
            AdapterResult.authenticated()
        )

    if change is None:

        change = (
            lambda task, password:
            ChangeOutcome.CHANGED
        )

    if verify is None:

        verify = (
            lambda task, password:
            True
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
        verify,
        password_factory=lambda: REPLACEMENT,
    )

    return BatchRotationEngine(
        scheduler,
        executor,
        environment["versions"],
    )


def test_empty_batch(environment):

    report = make_batch(environment).run()

    assert report.status == BatchStatus.COMPLETED
    assert report.attempted == 0
    assert report.completed == 0
    assert report.deferred == 0


def test_single_successful_rotation(environment):

    task = add_account(environment, "demo")

    report = make_batch(environment).run()

    assert report.completed_successfully
    assert report.completed == 1
    assert report.attempted == 1

    assert (
        environment["queue"].get(task.id).state
        == RotationState.COMPLETED
    )


def test_multiple_successful_rotations(environment):

    tasks = [
        add_account(
            environment,
            f"demo-{index}",
        )
        for index in range(4)
    ]

    report = make_batch(environment).run()

    assert report.completed_successfully
    assert report.completed == 4
    assert report.attempted == 4

    for task in tasks:

        credential = environment["store"].get(
            task.account_id
        )

        assert (
            credential.password.get_secret_value()
            == REPLACEMENT
        )

    assert environment["journal"].count() == 0


def test_mixed_success_and_two_factor(environment):

    first = add_account(environment, "first", 100)
    second = add_account(environment, "second", 90)
    third = add_account(environment, "third", 80)

    def authenticate(task):

        if task.id == second.id:

            return AdapterResult.challenge(
                ChallengeType.TOTP
            )

        return AdapterResult.authenticated()

    report = make_batch(
        environment,
        authentication=authenticate,
    ).run()

    assert report.status == BatchStatus.COMPLETED
    assert report.attempted == 3
    assert report.completed == 2
    assert report.deferred == 1
    assert report.requires_attention

    assert (
        environment["queue"].get(first.id).state
        == RotationState.COMPLETED
    )

    assert (
        environment["queue"].get(second.id).state
        == RotationState.DEFERRED
    )

    assert (
        environment["queue"].get(third.id).state
        == RotationState.COMPLETED
    )

    assert (
        environment["interventions"]
        .two_factor_count() == 1
    )


def test_all_accounts_require_two_factor(environment):

    for index in range(3):

        add_account(
            environment,
            f"demo-{index}",
        )

    report = make_batch(
        environment,
        authentication=lambda task:
            AdapterResult.challenge(
                ChallengeType.TOTP
            ),
    ).run()

    assert report.status == BatchStatus.COMPLETED
    assert report.attempted == 3
    assert report.completed == 0
    assert report.deferred == 3
    assert report.requires_attention


def test_deferred_password_preserved(environment):

    task = add_account(environment, "demo")

    make_batch(
        environment,
        authentication=lambda task:
            AdapterResult.challenge(
                ChallengeType.SMS
            ),
    ).run()

    credential = environment["store"].get(
        task.account_id
    )

    assert (
        credential.password.get_secret_value()
        == ORIGINAL
    )


def test_deferred_account_not_retried(environment):

    add_account(environment, "demo")

    batch = make_batch(
        environment,
        authentication=lambda task:
            AdapterResult.challenge(
                ChallengeType.TOTP
            ),
    )

    first = batch.run()
    second = batch.run()

    assert first.deferred == 1
    assert second.attempted == 0

    assert (
        environment["interventions"]
        .pending_count() == 1
    )


def test_completed_account_not_retried(environment):

    add_account(environment, "demo")

    batch = make_batch(environment)

    first = batch.run()
    second = batch.run()

    assert first.completed == 1
    assert second.attempted == 0


def test_risk_priority_preserved(environment):

    low = add_account(environment, "low", 20)
    high = add_account(environment, "high", 100)
    medium = add_account(environment, "medium", 60)

    visited = []

    def authenticate(task):

        visited.append(task.id)

        return AdapterResult.authenticated()

    report = make_batch(
        environment,
        authentication=authenticate,
    ).run()

    assert report.completed == 3

    assert visited == [
        high.id,
        medium.id,
        low.id,
    ]


def test_version_bound_before_authentication(
    environment,
):

    add_account(environment, "demo")

    def authenticate(task):

        binding = environment["versions"].get(
            task.id
        )

        assert binding is not None

        assert (
            binding.account_id
            == task.account_id
        )

        return AdapterResult.authenticated()

    report = make_batch(
        environment,
        authentication=authenticate,
    ).run()

    assert report.completed == 1


def test_batch_limit(environment):

    for index in range(3):

        add_account(
            environment,
            f"demo-{index}",
        )

    report = make_batch(environment).run(
        max_accounts=2
    )

    assert report.status == BatchStatus.LIMIT_REACHED
    assert report.completed == 2
    assert report.attempted == 2

    assert len(
        environment["queue"].pending_tasks()
    ) == 1


def test_exact_batch_limit_completes(environment):

    add_account(environment, "demo")

    report = make_batch(environment).run(
        max_accounts=1
    )

    assert report.status == BatchStatus.COMPLETED
    assert report.completed == 1


@pytest.mark.parametrize(
    "limit",
    [0, -1, True, 10001],
)
def test_invalid_batch_limit(environment, limit):

    with pytest.raises(BatchRotationError):

        make_batch(environment).run(
            max_accounts=limit
        )


def test_uncertain_change_stops_batch(environment):

    first = add_account(environment, "first", 100)
    second = add_account(environment, "second", 80)

    report = make_batch(
        environment,
        change=lambda task, password:
            ChangeOutcome.UNCERTAIN,
    ).run()

    assert report.status == BatchStatus.RECOVERY_REQUIRED
    assert report.attempted == 1
    assert report.completed == 0

    assert environment["journal"].count() == 1

    assert (
        environment["queue"].get(first.id).state
        == RotationState.RECOVERY_REQUIRED
    )

    assert (
        environment["queue"].get(second.id).state
        == RotationState.PENDING
    )


def test_partial_batch_success_preserved(environment):

    first = add_account(environment, "first", 100)
    second = add_account(environment, "second", 90)
    third = add_account(environment, "third", 80)

    def change(task, password):

        if task.id == second.id:

            return ChangeOutcome.UNCERTAIN

        return ChangeOutcome.CHANGED

    report = make_batch(
        environment,
        change=change,
    ).run()

    assert report.status == BatchStatus.RECOVERY_REQUIRED
    assert report.completed == 1
    assert report.attempted == 2

    assert (
        environment["queue"].get(first.id).state
        == RotationState.COMPLETED
    )

    assert (
        environment["queue"].get(third.id).state
        == RotationState.PENDING
    )


def test_verification_failure_stops_batch(
    environment,
):

    add_account(environment, "first", 100)
    add_account(environment, "second", 80)

    report = make_batch(
        environment,
        verify=lambda task, password: False,
    ).run()

    assert report.status == BatchStatus.RECOVERY_REQUIRED
    assert report.attempted == 1
    assert environment["journal"].count() == 1


def test_existing_recovery_blocks_batch(environment):

    task = add_account(environment, "demo")

    environment["journal"].stage(
        task.id,
        task.account_id,
        REPLACEMENT,
    )

    report = make_batch(environment).run()

    assert report.status == BatchStatus.RECOVERY_REQUIRED
    assert report.attempted == 0


def test_rate_limit_stops_batch(environment):

    add_account(environment, "first", 100)
    add_account(environment, "second", 80)

    report = make_batch(
        environment,
        authentication=lambda task:
            AdapterResult.challenge(
                ChallengeType.RATE_LIMITED
            ),
    ).run()

    assert report.status == BatchStatus.RATE_LIMITED
    assert report.attempted == 1
    assert report.deferred == 1


def test_attended_mode_pauses(environment):

    task = add_account(environment, "demo")

    report = make_batch(
        environment,
        authentication=lambda task:
            AdapterResult.challenge(
                ChallengeType.TOTP
            ),
    ).run(
        mode=RotationMode.ATTENDED
    )

    assert report.status == BatchStatus.USER_INTERVENTION
    assert report.deferred == 0

    assert (
        environment["queue"].get(task.id).state
        == RotationState.PENDING
    )


def test_cancelled_before_batch(environment):

    add_account(environment, "demo")

    report = make_batch(environment).run(
        cancellation_callback=lambda: True
    )

    assert report.status == BatchStatus.CANCELLED
    assert report.attempted == 0


def test_cancelled_after_successful_rotation(
    environment,
):

    add_account(environment, "first", 100)
    add_account(environment, "second", 80)

    def cancelled():

        return (
            environment["queue"]
            .statistics().completed >= 1
        )

    report = make_batch(environment).run(
        cancellation_callback=cancelled
    )

    assert report.status == BatchStatus.CANCELLED
    assert report.completed == 1
    assert report.attempted == 1


def test_locked_vault_stops_batch(environment):

    task = add_account(environment, "demo")

    attempted = []

    def authenticate(task):

        attempted.append(task.id)

        return AdapterResult.authenticated()

    batch = make_batch(
        environment,
        authentication=authenticate,
    )

    vault = environment["vault"]

    vault.lock()

    with pytest.raises(
        BatchRotationError,
        match="Vault must be unlocked",
    ):

        batch.run()

    assert attempted == []

    assert vault.unlock(MASTER)

    assert environment["queue"].get(
        task.id
    ).state == RotationState.PENDING

    assert environment["journal"].count() == 0

    assert (
        environment["store"]
        .get(task.account_id)
        .password.get_secret_value()
        == ORIGINAL
    )


def test_stale_credential_blocks_batch(environment):

    task = add_account(environment, "demo")

    environment["versions"].bind(task.id)

    with sqlite3.connect(
        environment["path"]
    ) as connection:

        connection.execute(
            """
            UPDATE credentials
            SET encrypted_data = ?
            WHERE id = ?
            """,
            (b"x" * 64, task.account_id),
        )

    report = make_batch(environment).run()

    assert report.status == BatchStatus.SAFETY_STOP
    assert report.attempted == 0


def test_report_excludes_passwords(environment):

    add_account(environment, "demo")

    report = make_batch(environment).run()

    assert MASTER not in repr(report)
    assert ORIGINAL not in repr(report)
    assert REPLACEMENT not in repr(report)


def test_batch_report_statistics(environment):

    add_account(environment, "first", 100)
    add_account(environment, "second", 80)

    report = make_batch(environment).run()

    assert report.processed == 2
    assert report.completed == 2
    assert report.deferred == 0
    assert not report.requires_attention

    assert len(report.scheduler_reports) == 2
    assert len(report.execution_reports) == 2


def test_final_queue_consistency(environment):

    add_account(environment, "first", 100)
    second = add_account(environment, "second", 80)

    def authenticate(task):

        if task.id == second.id:

            return AdapterResult.challenge(
                ChallengeType.EMAIL
            )

        return AdapterResult.authenticated()

    report = make_batch(
        environment,
        authentication=authenticate,
    ).run()

    assert report.completed == 1
    assert report.deferred == 1

    reconciliation = (
        environment["reconciler"].inspect()
    )

    assert not reconciliation.requires_attention


def test_authentication_error_stops_batch(
    environment,
):

    add_account(environment, "demo")

    report = make_batch(
        environment,
        authentication=lambda task:
            AdapterResult.error(),
    ).run()

    assert report.status == BatchStatus.SAFETY_STOP
    assert report.completed == 0
    assert environment["journal"].count() == 0
