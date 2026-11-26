import sqlite3

import pytest

from vaultrotate.core.models import Credential

from vaultrotate.core.rotation import (
    RotationState,
    TERMINAL_STATES,
)

from vaultrotate.core.authentication_challenge import (
    ChallengeType,
    ChallengeStage,
    RotationMode,
)

from vaultrotate.core.persistent_rotation_queue import (
    PersistentRotationQueue,
)

from vaultrotate.core.rotation_deferral import (
    RotationDeferralController,
    RotationDeferralError,
)

from vaultrotate.storage.vault import Vault
from vaultrotate.storage.credentials import CredentialStore

from vaultrotate.storage.credential_guard import (
    CredentialGuardError,
)

from vaultrotate.storage.recovery_journal import (
    RecoveryJournal,
    RecoveryJournalError,
)

from vaultrotate.storage.rotation_repository import (
    RotationRepository,
)

from vaultrotate.storage.intervention_repository import (
    InterventionRepository,
)


MASTER = "Dummy-Master-Password!2026"
PASSWORD = "Dummy-Original-Password!2026"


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
        password=PASSWORD,
    )

    store.add(credential)

    journal = RecoveryJournal(vault, path)
    journal.initialize()

    repository = RotationRepository(journal)
    repository.initialize()

    queue = PersistentRotationQueue(repository)

    task = queue.add(credential.id, 100)

    interventions = InterventionRepository(
        journal,
        repository,
    )

    interventions.initialize()

    controller = RotationDeferralController(
        journal,
        repository,
        interventions,
    )

    yield (
        vault,
        path,
        store,
        credential,
        journal,
        repository,
        queue,
        task,
        interventions,
        controller,
    )

    vault.lock()


def defer(
    environment,
    challenge=ChallengeType.TOTP,
    stage=ChallengeStage.LOGIN,
    mode=RotationMode.UNATTENDED,
):

    task = environment[7]

    return environment[9].defer(
        task.id,
        challenge,
        stage,
        mode,
    )


def test_successful_deferral(environment):

    defer(environment)

    task = environment[7]

    assert (
        environment[6].get(task.id).state
        == RotationState.DEFERRED
    )


def test_intervention_persisted(environment):

    intervention = defer(environment)

    assert (
        environment[8].get(intervention.id)
        == intervention
    )


def test_two_factor_dashboard_record(environment):

    intervention = defer(environment)

    assert intervention.is_two_factor

    assert (
        environment[8].two_factor_count()
        == 1
    )


def test_deferred_state_is_not_terminal():

    assert (
        RotationState.DEFERRED
        not in TERMINAL_STATES
    )


def test_original_password_preserved(environment):

    defer(environment)

    credential = environment[2].get(
        environment[3].id
    )

    assert (
        credential.password.get_secret_value()
        == PASSWORD
    )


def test_no_recovery_record_created(environment):

    defer(environment)

    assert environment[4].count() == 0


def test_deferred_account_not_pending(environment):

    defer(environment)

    task = environment[7]

    pending = environment[6].pending_tasks()

    assert all(
        item.id != task.id
        for item in pending
    )


def test_next_account_remains_available(environment):

    defer(environment)

    second = Credential(
        name="Second Demo Account",
        url="https://second.example.invalid",
        username="second-user",
        password=PASSWORD,
    )

    environment[2].add(second)

    next_task = environment[6].add(
        second.id,
        50,
    )

    assert (
        environment[6].next_pending()
        == next_task
    )


@pytest.mark.parametrize(
    "challenge",
    [
        ChallengeType.TOTP,
        ChallengeType.SMS,
        ChallengeType.EMAIL,
        ChallengeType.PUSH,
        ChallengeType.CAPTCHA,
        ChallengeType.PASSKEY,
        ChallengeType.RATE_LIMITED,
    ],
)
def test_unattended_challenge_deferral(
    environment,
    challenge,
):

    intervention = defer(
        environment,
        challenge,
    )

    assert intervention.is_deferred
    assert intervention.can_continue_batch


def test_attended_pause_not_deferred(environment):

    with pytest.raises(RotationDeferralError):

        defer(
            environment,
            mode=RotationMode.ATTENDED,
        )

    assert environment[8].count() == 0


@pytest.mark.parametrize(
    "stage",
    [
        ChallengeStage.CHANGE_SUBMISSION,
        ChallengeStage.POST_CHANGE,
        ChallengeStage.VERIFICATION,
        ChallengeStage.UNKNOWN,
    ],
)
def test_unsafe_stage_rejected(
    environment,
    stage,
):

    with pytest.raises(RotationDeferralError):

        defer(
            environment,
            stage=stage,
        )

    assert environment[8].count() == 0


def test_pre_change_deferral(environment):

    intervention = defer(
        environment,
        stage=ChallengeStage.PRE_CHANGE,
    )

    assert intervention.is_deferred


def test_duplicate_deferral_rejected(environment):

    defer(environment)

    with pytest.raises(RotationDeferralError):

        defer(environment)

    assert environment[8].count() == 1


def test_recovery_record_blocks_deferral(environment):

    task = environment[7]

    environment[4].stage(
        task.id,
        task.account_id,
        "Dummy-Replacement-Password!2026",
    )

    with pytest.raises(RotationDeferralError):

        defer(environment)

    assert environment[4].count() == 1
    assert environment[8].count() == 0


def test_generated_rotation_not_deferred(environment):

    task = environment[7]

    environment[6].advance(
        task.id,
        RotationState.GENERATED,
    )

    with pytest.raises(RotationDeferralError):

        defer(environment)


def test_missing_credential_blocks_deferral(environment):

    task = environment[7]

    with sqlite3.connect(
        environment[1]
    ) as connection:

        connection.execute(
            "DELETE FROM credentials WHERE id = ?",
            (task.account_id,),
        )

    with pytest.raises(RotationDeferralError):

        defer(environment)


def test_locked_vault_blocks_deferral(environment):

    environment[0].lock()

    with pytest.raises(RecoveryJournalError):

        defer(environment)


def test_deferred_credential_protected(environment):

    defer(environment)

    protection = environment[2].get_protection(
        environment[3].id
    )

    assert protection.is_protected


def test_deferred_credential_cannot_be_deleted(
    environment,
):

    defer(environment)

    with pytest.raises(CredentialGuardError):

        environment[2].delete(
            environment[3].id
        )


def test_atomic_deferral_rolls_back(environment):

    task = environment[7]

    with sqlite3.connect(
        environment[1]
    ) as connection:

        connection.execute(
            """
            CREATE TRIGGER block_deferral
            BEFORE UPDATE ON rotation_tasks
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Simulated deferral failure'
                );
            END
            """
        )

    with pytest.raises(sqlite3.DatabaseError):

        defer(environment)

    assert environment[8].count() == 0

    assert (
        environment[6].get(task.id).state
        == RotationState.PENDING
    )


def test_deferral_survives_restart(environment):

    intervention = defer(environment)

    task = environment[7]

    environment[0].lock()

    reopened = Vault(environment[1])
    reopened.unlock(MASTER)

    try:

        journal = RecoveryJournal(
            reopened,
            environment[1],
        )

        repository = RotationRepository(
            journal
        )

        interventions = InterventionRepository(
            journal,
            repository,
        )

        assert (
            repository.get(task.id).state
            == RotationState.DEFERRED
        )

        assert (
            interventions.get(intervention.id)
            == intervention
        )

    finally:
        reopened.lock()
