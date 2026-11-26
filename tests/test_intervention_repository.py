import sqlite3

from dataclasses import replace

import pytest

from vaultrotate.core.models import Credential

from vaultrotate.core.authentication_challenge import (
    ChallengeType,
    ChallengeCategory,
    ChallengeStage,
    ChallengeDisposition,
    RotationMode,
    InterventionStatus,
    create_intervention,
)

from vaultrotate.core.persistent_rotation_queue import (
    PersistentRotationQueue,
)

from vaultrotate.storage.vault import Vault
from vaultrotate.storage.credentials import CredentialStore

from vaultrotate.storage.recovery_journal import (
    RecoveryJournal,
    RecoveryJournalError,
)

from vaultrotate.storage.rotation_repository import (
    RotationRepository,
)

from vaultrotate.storage.intervention_repository import (
    InterventionRepository,
    InterventionRepositoryError,
    derive_intervention_key,
    encrypt_intervention,
    decrypt_intervention,
)


MASTER = "Dummy-Master-Password!2026"
PASSWORD = "Dummy-Account-Password!2026"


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

    task = queue.add(
        credential.id,
        100,
    )

    interventions = InterventionRepository(
        journal,
        repository,
    )

    interventions.initialize()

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
    )

    vault.lock()


def make_intervention(
    environment,
    challenge=ChallengeType.TOTP,
    stage=ChallengeStage.LOGIN,
    mode=RotationMode.UNATTENDED,
):

    task = environment[7]

    return create_intervention(
        task.id,
        task.account_id,
        challenge,
        stage,
        mode,
    )


def test_empty_repository(environment):

    repository = environment[8]

    assert repository.count() == 0
    assert repository.pending_count() == 0
    assert repository.two_factor_count() == 0


def test_add_intervention(environment):

    repository = environment[8]

    intervention = make_intervention(
        environment
    )

    assert repository.add(intervention) == intervention
    assert repository.count() == 1


def test_retrieve_intervention(environment):

    repository = environment[8]

    intervention = make_intervention(
        environment
    )

    repository.add(intervention)

    assert (
        repository.get(intervention.id)
        == intervention
    )


def test_missing_intervention(environment):

    assert (
        environment[8].get("missing")
        is None
    )


def test_pending_interventions(environment):

    repository = environment[8]

    intervention = make_intervention(
        environment
    )

    repository.add(intervention)

    assert (
        repository.pending_interventions()
        == (intervention,)
    )


@pytest.mark.parametrize(
    "challenge",
    [
        ChallengeType.TOTP,
        ChallengeType.SMS,
        ChallengeType.EMAIL,
        ChallengeType.PUSH,
        ChallengeType.BACKUP_CODE,
        ChallengeType.SECURITY_KEY,
    ],
)
def test_two_factor_filter(
    environment,
    challenge,
):

    repository = environment[8]

    intervention = make_intervention(
        environment,
        challenge,
    )

    repository.add(intervention)

    assert repository.two_factor_count() == 1

    assert (
        repository.two_factor_interventions()
        == (intervention,)
    )


def test_captcha_excluded_from_two_factor(
    environment,
):

    repository = environment[8]

    intervention = make_intervention(
        environment,
        ChallengeType.CAPTCHA,
    )

    repository.add(intervention)

    assert repository.pending_count() == 1
    assert repository.two_factor_count() == 0


def test_account_filter(environment):

    repository = environment[8]

    intervention = make_intervention(
        environment
    )

    repository.add(intervention)

    assert (
        repository.for_account(
            intervention.account_id
        )
        == (intervention,)
    )

    assert repository.for_account("missing") == ()


def test_task_filter(environment):

    repository = environment[8]

    intervention = make_intervention(
        environment
    )

    repository.add(intervention)

    assert (
        repository.for_task(
            intervention.task_id
        )
        == (intervention,)
    )


def test_duplicate_intervention_rejected(
    environment,
):

    repository = environment[8]

    intervention = make_intervention(
        environment
    )

    repository.add(intervention)

    with pytest.raises(
        InterventionRepositoryError
    ):

        repository.add(intervention)

    assert repository.count() == 1


def test_duplicate_pending_intervention_rejected(
    environment,
):

    repository = environment[8]

    first = make_intervention(environment)

    second = make_intervention(
        environment,
        ChallengeType.SMS,
    )

    repository.add(first)

    with pytest.raises(
        InterventionRepositoryError
    ):

        repository.add(second)

    assert repository.count() == 1


def test_unknown_task_rejected(environment):

    repository = environment[8]

    intervention = create_intervention(
        "missing-task",
        environment[3].id,
        ChallengeType.TOTP,
        ChallengeStage.LOGIN,
        RotationMode.UNATTENDED,
    )

    with pytest.raises(
        InterventionRepositoryError
    ):

        repository.add(intervention)


def test_account_mismatch_rejected(environment):

    intervention = replace(
        make_intervention(environment),
        account_id="different-account",
    )

    with pytest.raises(
        InterventionRepositoryError
    ):

        environment[8].add(intervention)


def test_terminal_task_rejected(environment):

    task = environment[7]
    queue = environment[6]

    queue.cancel(task.id)

    with pytest.raises(
        InterventionRepositoryError
    ):

        environment[8].add(
            make_intervention(environment)
        )


def test_non_pending_intervention_rejected(
    environment,
):

    intervention = replace(
        make_intervention(environment),
        status=InterventionStatus.RESOLVED,
    )

    with pytest.raises(
        InterventionRepositoryError
    ):

        environment[8].add(intervention)


def test_invalid_category_rejected(environment):

    intervention = replace(
        make_intervention(environment),
        category=ChallengeCategory.LOGIN_FAILED,
    )

    with pytest.raises(
        InterventionRepositoryError
    ):

        environment[8].add(intervention)


def test_invalid_disposition_rejected(
    environment,
):

    intervention = replace(
        make_intervention(environment),
        disposition=ChallengeDisposition.PAUSE,
    )

    with pytest.raises(
        InterventionRepositoryError
    ):

        environment[8].add(intervention)


def test_encryption_round_trip(environment):

    vault = environment[0]

    intervention = make_intervention(
        environment
    )

    encrypted = encrypt_intervention(
        vault._key,
        intervention,
    )

    restored = decrypt_intervention(
        vault._key,
        intervention.id,
        intervention.task_id,
        intervention.account_id,
        encrypted,
    )

    assert restored == intervention


def test_randomized_ciphertext(environment):

    vault = environment[0]

    intervention = make_intervention(
        environment
    )

    first = encrypt_intervention(
        vault._key,
        intervention,
    )

    second = encrypt_intervention(
        vault._key,
        intervention,
    )

    assert first != second


def test_key_separation(environment):

    key = environment[0]._key

    derived = derive_intervention_key(key)

    assert len(derived) == 32
    assert derived != key
    assert derived == derive_intervention_key(key)


def test_wrong_key_rejected(environment):

    intervention = make_intervention(
        environment
    )

    encrypted = encrypt_intervention(
        environment[0]._key,
        intervention,
    )

    with pytest.raises(
        InterventionRepositoryError
    ):

        decrypt_intervention(
            b"x" * 32,
            intervention.id,
            intervention.task_id,
            intervention.account_id,
            encrypted,
        )


@pytest.mark.parametrize(
    "column,value",
    [
        ("id", "modified-id"),
        ("task_id", "modified-task"),
        ("account_id", "modified-account"),
        ("encrypted_data", b"invalid"),
    ],
)
def test_database_tampering_rejected(
    environment,
    column,
    value,
):

    repository = environment[8]

    intervention = make_intervention(
        environment
    )

    repository.add(intervention)

    with sqlite3.connect(
        environment[1]
    ) as connection:

        connection.execute(
            f"""
            UPDATE authentication_interventions
            SET {column} = ?
            """,
            (value,),
        )

    with pytest.raises(
        InterventionRepositoryError
    ):

        repository.list_interventions()


def test_locked_vault_blocks_read(environment):

    environment[0].lock()

    with pytest.raises(RecoveryJournalError):

        environment[8].list_interventions()


def test_locked_vault_blocks_write(environment):

    intervention = make_intervention(
        environment
    )

    environment[0].lock()

    with pytest.raises(RecoveryJournalError):

        environment[8].add(intervention)


def test_persistence_after_restart(environment):

    intervention = make_intervention(
        environment
    )

    environment[8].add(intervention)

    environment[0].lock()

    vault = Vault(environment[1])
    vault.unlock(MASTER)

    try:

        journal = RecoveryJournal(
            vault,
            environment[1],
        )

        rotation_repository = RotationRepository(
            journal
        )

        repository = InterventionRepository(
            journal,
            rotation_repository,
        )

        assert (
            repository.get(intervention.id)
            == intervention
        )

        assert repository.two_factor_count() == 1

    finally:
        vault.lock()


def test_recovery_intervention_preserved(
    environment,
):

    repository = environment[8]

    intervention = make_intervention(
        environment,
        ChallengeType.TOTP,
        ChallengeStage.POST_CHANGE,
    )

    repository.add(intervention)

    restored = repository.get(
        intervention.id
    )

    assert restored.requires_recovery
    assert not restored.can_continue_batch


def test_attended_intervention_preserved(
    environment,
):

    repository = environment[8]

    intervention = make_intervention(
        environment,
        mode=RotationMode.ATTENDED,
    )

    repository.add(intervention)

    assert (
        repository.get(intervention.id).disposition
        == ChallengeDisposition.PAUSE
    )


def test_challenge_details_encrypted(environment):

    repository = environment[8]

    repository.add(
        make_intervention(environment)
    )

    with sqlite3.connect(
        environment[1]
    ) as connection:

        row = connection.execute(
            """
            SELECT encrypted_data
            FROM authentication_interventions
            """
        ).fetchone()

    assert b"Authenticator app" not in row[0]
    assert b"2FA Required" not in row[0]
    assert b"During login" not in row[0]
    assert b"Unattended" not in row[0]


def test_initialization_preserves_records(
    environment,
):

    repository = environment[8]

    intervention = make_intervention(
        environment
    )

    repository.add(intervention)
    repository.initialize()

    assert (
        repository.get(intervention.id)
        == intervention
    )


def test_original_credential_preserved(environment):

    repository = environment[8]

    repository.add(
        make_intervention(environment)
    )

    credential = environment[2].get(
        environment[3].id
    )

    assert (
        credential.password.get_secret_value()
        == PASSWORD
    )


def test_rotation_state_preserved(environment):

    repository = environment[8]
    task = environment[7]

    repository.add(
        make_intervention(environment)
    )

    assert environment[6].get(task.id) == task


def test_multiple_accounts(environment):

    repository = environment[8]
    store = environment[2]
    queue = environment[6]

    repository.add(
        make_intervention(environment)
    )

    second = Credential(
        name="Second Account",
        url="https://second.example.invalid",
        username="second-user",
        password=PASSWORD,
    )

    store.add(second)

    task = queue.add(second.id, 80)

    intervention = create_intervention(
        task.id,
        task.account_id,
        ChallengeType.EMAIL,
        ChallengeStage.LOGIN,
        RotationMode.UNATTENDED,
    )

    repository.add(intervention)

    assert repository.count() == 2
    assert repository.pending_count() == 2
    assert repository.two_factor_count() == 2
