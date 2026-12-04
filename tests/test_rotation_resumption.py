from owned_rotation_helpers import defer_owned

import sqlite3

import pytest

from vaultrotate.core.models import Credential

from vaultrotate.core.rotation import RotationState

from vaultrotate.core.authentication_challenge import (
    ChallengeType,
    ChallengeStage,
    RotationMode,
    InterventionStatus,
)

from vaultrotate.core.persistent_rotation_queue import (
    PersistentRotationQueue,
)

from vaultrotate.core.rotation_deferral import (
    RotationDeferralController,
)

from vaultrotate.core.rotation_resumption import (
    RotationResumptionController,
    RotationResumptionError,
)

from vaultrotate.storage.vault import Vault

from vaultrotate.storage.credentials import (
    CredentialStore,
)

from vaultrotate.storage.recovery_journal import (
    RecoveryJournal,
    RecoveryJournalError,
)

from vaultrotate.storage.rotation_repository import (
    RotationRepository,
)

from vaultrotate.storage.rotation_version import (
    RotationVersionStore,
)

from vaultrotate.storage.intervention_repository import (
    InterventionRepository,
    InterventionRepositoryError,
)

from vaultrotate.storage.recovery_reconciliation import (
    RecoveryReconciler,
)


MASTER = "Dummy-Master-Password!2026"
ORIGINAL = "Dummy-Original-Password!2026"


@pytest.fixture
def environment(tmp_path):

    path = tmp_path / "vault.db"

    vault = Vault(path)
    vault.create(MASTER)

    store = CredentialStore(vault)

    credential = Credential(
        name="Demo Account",
        url="https://example.invalid",
        username="dummy-user",
        password=ORIGINAL,
    )

    store.add(credential)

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

    resumption = RotationResumptionController(
        journal,
        repository,
        interventions,
        versions,
    )

    task = queue.add(credential.id, 100)

    versions.bind(task.id)

    intervention = defer_owned(
        deferral,
        versions,
        task.id,
        ChallengeType.TOTP,
        ChallengeStage.LOGIN,
        RotationMode.UNATTENDED,
    )

    yield {
        "vault": vault,
        "path": path,
        "store": store,
        "credential": credential,
        "journal": journal,
        "repository": repository,
        "queue": queue,
        "versions": versions,
        "interventions": interventions,
        "deferral": deferral,
        "resumption": resumption,
        "task": task,
        "intervention": intervention,
    }

    vault.lock()


def resume(environment):

    return environment["resumption"].resume(
        environment["intervention"].id,
        confirmed=True,
    )


def test_successful_resumption(environment):

    updated = resume(environment)

    assert updated.state == RotationState.PENDING

    assert updated.id == environment["task"].id


def test_rotation_returns_to_pending_queue(environment):

    updated = resume(environment)

    assert (
        environment["queue"].next_pending()
        == updated
    )


def test_intervention_marked_resolved(environment):

    resume(environment)

    record = environment["interventions"].get(
        environment["intervention"].id
    )

    assert record.status == InterventionStatus.RESOLVED

    assert not record.is_pending


def test_resolved_intervention_preserved(environment):

    resume(environment)

    interventions = environment["interventions"]

    assert interventions.count() == 1
    assert interventions.pending_count() == 0


def test_two_factor_count_updated(environment):

    resume(environment)

    assert (
        environment["interventions"].two_factor_count()
        == 0
    )


def test_original_password_preserved(environment):

    resume(environment)

    credential = environment["store"].get(
        environment["credential"].id
    )

    assert (
        credential.password.get_secret_value()
        == ORIGINAL
    )


def test_resumption_creates_no_recovery_data(environment):

    resume(environment)

    assert environment["journal"].count() == 0


@pytest.mark.parametrize(
    "confirmation",
    [False, None, 1, "yes"],
)
def test_explicit_confirmation_required(
    environment,
    confirmation,
):

    with pytest.raises(RotationResumptionError):

        environment["resumption"].resume(
            environment["intervention"].id,
            confirmed=confirmation,
        )

    assert (
        environment["interventions"].pending_count()
        == 1
    )


def test_duplicate_resumption_rejected(environment):

    resume(environment)

    with pytest.raises(RotationResumptionError):

        resume(environment)


def test_unknown_intervention_rejected(environment):

    with pytest.raises(RotationResumptionError):

        environment["resumption"].resume(
            "missing-intervention",
            confirmed=True,
        )


@pytest.mark.parametrize(
    "identifier",
    [None, "", " ", 123, "x" * 257],
)
def test_invalid_intervention_identifier(
    environment,
    identifier,
):

    with pytest.raises(RotationResumptionError):

        environment["resumption"].resume(
            identifier,
            confirmed=True,
        )


def test_locked_vault_blocks_resumption(environment):

    environment["vault"].lock()

    with pytest.raises(RecoveryJournalError):

        resume(environment)


def test_missing_credential_blocks_resumption(environment):

    with sqlite3.connect(
        environment["path"]
    ) as connection:

        connection.execute(
            "DELETE FROM credentials WHERE id = ?",
            (environment["credential"].id,),
        )

    with pytest.raises(RotationResumptionError):

        resume(environment)


def test_missing_version_binding_blocks_resumption(
    environment,
):

    with sqlite3.connect(
        environment["path"]
    ) as connection:

        connection.execute(
            "DELETE FROM rotation_versions WHERE task_id = ?",
            (environment["task"].id,),
        )

    with pytest.raises(RotationResumptionError):

        resume(environment)


def test_corrupted_intervention_blocks_resumption(
    environment,
):

    with sqlite3.connect(
        environment["path"]
    ) as connection:

        connection.execute(
            """
            UPDATE authentication_interventions
            SET encrypted_data = ?
            """,
            (b"invalid",),
        )

    with pytest.raises(InterventionRepositoryError):

        resume(environment)


def test_recovery_data_blocks_resumption(environment):

    task = environment["task"]

    environment["journal"].stage(
        task.id,
        task.account_id,
        "Dummy-Replacement-Password!2026",
    )

    with pytest.raises(RotationResumptionError):

        resume(environment)

    assert environment["journal"].count() == 1


def test_invalid_task_state_blocks_resumption(
    environment,
):

    with sqlite3.connect(
        environment["path"]
    ) as connection:

        connection.execute(
            """
            UPDATE rotation_tasks
            SET state = ?
            WHERE id = ?
            """,
            (
                RotationState.PENDING.value,
                environment["task"].id,
            ),
        )

    with pytest.raises(RotationResumptionError):

        resume(environment)


def test_atomic_resumption_rollback(environment):

    with sqlite3.connect(
        environment["path"]
    ) as connection:

        connection.execute(
            """
            CREATE TRIGGER block_resumption
            BEFORE UPDATE ON rotation_tasks
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Simulated resumption failure'
                );
            END
            """
        )

    with pytest.raises(sqlite3.DatabaseError):

        resume(environment)

    assert (
        environment["interventions"].pending_count()
        == 1
    )

    task = environment["queue"].get(
        environment["task"].id
    )

    assert task.state == RotationState.DEFERRED


def test_account_can_be_deferred_again(environment):

    task = resume(environment)

    second = defer_owned(
        environment["deferral"],
        environment["versions"],
        task.id,
        ChallengeType.SMS,
        ChallengeStage.LOGIN,
        RotationMode.UNATTENDED,
    )

    assert (
        second.id != environment["intervention"].id
    )

    assert environment["interventions"].count() == 2

    assert (
        environment["interventions"].pending_count()
        == 1
    )


def test_resumed_rotation_remains_consistent(environment):

    resume(environment)

    reconciler = RecoveryReconciler(
        environment["journal"],
        environment["repository"],
    )

    report = reconciler.inspect()

    assert not report.requires_attention


def test_resumption_persists_after_restart(environment):

    resume(environment)

    environment["vault"].lock()

    reopened = Vault(environment["path"])
    reopened.unlock(MASTER)

    try:

        journal = RecoveryJournal(
            reopened,
            environment["path"],
        )

        repository = RotationRepository(journal)

        interventions = InterventionRepository(
            journal,
            repository,
        )

        task = repository.get(
            environment["task"].id
        )

        assert task.state == RotationState.PENDING

        record = interventions.get(
            environment["intervention"].id
        )

        assert record.status == InterventionStatus.RESOLVED

    finally:

        reopened.lock()


def test_resumption_preserves_task_priority(environment):

    updated = resume(environment)

    assert updated.risk_score == 100

    assert (
        updated.created_at
        == environment["task"].created_at
    )


def test_resumed_credential_remains_protected(environment):

    resume(environment)

    protection = environment["store"].get_protection(
        environment["credential"].id
    )

    assert protection.is_protected
