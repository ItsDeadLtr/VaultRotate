from dataclasses import replace
from unittest.mock import patch

import pytest

from pydantic import SecretStr

from test_batch_rotation import environment

from test_manual_rotation_management import (
    manager,
    legacy_rotation,
    insert_claim,
)

from test_queue_policy_filtering import (
    PASSWORD,
    REPLACEMENT,
)

from test_lifecycle_account_policy import (
    create_legacy_intervention,
    set_legacy_state,
)

from vaultrotate.core.rotation import RotationState

from vaultrotate.core.authentication_challenge import (
    ChallengeType,
    ChallengeStage,
    ChallengeDisposition,
    InterventionStatus,
    create_intervention,
    RotationMode,
)

from vaultrotate.core.account_classification import (
    AccountCategory,
)

from vaultrotate.core.manual_rotation_management import (
    ManualRotationManagementError,
)

from vaultrotate.storage.intervention_repository import (
    encrypt_intervention,
)

from vaultrotate.storage.rotation_lock import (
    rotation_execution_lock,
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
    "https://agency.mil",
    "https://agency.gov.uk",
)


def deferred_rotation(
    environment,
    url="https://chase.com",
    challenge=ChallengeType.TOTP,
    **kwargs,
):

    credential, task = legacy_rotation(
        environment,
        url,
        **kwargs,
    )

    intervention = create_legacy_intervention(
        environment,
        task,
        challenge,
    )

    return credential, task, intervention


def assert_unchanged(
    environment,
    task,
    intervention,
):

    current_task = environment["queue"].get(
        task.id
    )

    assert (
        current_task.state
        == RotationState.DEFERRED
    )

    current_intervention = (
        environment["interventions"].get(
            intervention.id
        )
    )

    assert current_intervention == intervention


@pytest.mark.parametrize(
    "url",
    RESTRICTED_URLS,
)
@pytest.mark.parametrize(
    "challenge",
    [
        ChallengeType.TOTP,
        ChallengeType.CAPTCHA,
    ],
)
def test_restricted_intervention_dismissal(
    environment,
    manager,
    url,
    challenge,
):

    credential, task, intervention = (
        deferred_rotation(
            environment,
            url,
            challenge,
        )
    )

    result = manager.dismiss_intervention(
        intervention.id,
        confirmed=True,
    )

    assert result.state == RotationState.CANCELLED

    assert result.account_id == credential.id

    assert result.task_id == task.id

    current_task = environment["queue"].get(
        task.id
    )

    assert (
        current_task.state
        == RotationState.CANCELLED
    )

    current = environment["interventions"].get(
        intervention.id
    )

    assert (
        current.status
        == InterventionStatus.DISMISSED
    )

    assert not current.is_pending

    assert current.id == intervention.id

    assert current.task_id == intervention.task_id

    assert current.account_id == intervention.account_id

    assert current.challenge_type == intervention.challenge_type

    assert current.created_at == intervention.created_at

    assert current.updated_at >= intervention.updated_at


@pytest.mark.parametrize(
    "challenge",
    list(ChallengeType),
)
def test_all_deferred_challenge_types(
    environment,
    manager,
    challenge,
):

    _, task, intervention = deferred_rotation(
        environment,
        challenge=challenge,
    )

    result = manager.dismiss_intervention(
        intervention.id,
        confirmed=True,
    )

    assert result.state == RotationState.CANCELLED

    assert environment["interventions"].pending_count() == 0


def test_unknown_account_dismissal(
    environment,
    manager,
):

    _, task, intervention = deferred_rotation(
        environment,
        "https://example.com",
    )

    result = manager.dismiss_intervention(
        intervention.id,
        confirmed=True,
    )

    assert result.state == RotationState.CANCELLED


def test_unsupported_account_dismissal(
    environment,
    manager,
):

    _, task, intervention = deferred_rotation(
        environment,
        "https://example.com",
        category=AccountCategory.GENERAL,
    )

    result = manager.dismiss_intervention(
        intervention.id,
        confirmed=True,
    )

    assert (
        result.restriction_reason
        == "Unsupported website"
    )


def test_user_restricted_account_dismissal(
    environment,
    manager,
):

    _, task, intervention = deferred_rotation(
        environment,
        "https://example.com",
        category=AccountCategory.GENERAL,
        manual_only=True,
    )

    result = manager.dismiss_intervention(
        intervention.id,
        confirmed=True,
    )

    assert (
        result.restriction_reason
        == "User-defined account restriction"
    )


@pytest.mark.parametrize(
    "confirmed",
    [False, None, 1, "yes", "True"],
)
def test_explicit_confirmation_required(
    environment,
    manager,
    confirmed,
):

    _, task, intervention = deferred_rotation(
        environment
    )

    with pytest.raises(
        ManualRotationManagementError,
        match="confirmation required",
    ):

        manager.dismiss_intervention(
            intervention.id,
            confirmed=confirmed,
        )

    assert_unchanged(
        environment,
        task,
        intervention,
    )


def test_original_credential_preserved(
    environment,
    manager,
):

    credential, task, intervention = (
        deferred_rotation(environment)
    )

    manager.dismiss_intervention(
        intervention.id,
        confirmed=True,
    )

    stored = environment["store"].get(
        credential.id
    )

    assert stored == credential


def test_credential_editing_available_after_dismissal(
    environment,
    manager,
):

    credential, task, intervention = (
        deferred_rotation(environment)
    )

    store = environment["store"]

    assert store.get_protection(
        credential.id
    ).is_protected

    manager.dismiss_intervention(
        intervention.id,
        confirmed=True,
    )

    assert store.get_protection(
        credential.id
    ).can_edit

    updated = credential.model_copy(
        update={
            "password": SecretStr(REPLACEMENT),
        }
    )

    store.update(updated)

    assert (
        store.get(credential.id)
        .password.get_secret_value()
        == REPLACEMENT
    )


def test_dismissal_preserves_history(
    environment,
    manager,
):

    _, task, intervention = deferred_rotation(
        environment
    )

    manager.dismiss_intervention(
        intervention.id,
        confirmed=True,
    )

    assert environment["interventions"].count() == 1

    assert environment["interventions"].pending_count() == 0

    assert len(environment["queue"]) == 1


def test_dismissal_does_not_resume_rotation(
    environment,
    manager,
):

    _, task, intervention = deferred_rotation(
        environment
    )

    manager.dismiss_intervention(
        intervention.id,
        confirmed=True,
    )

    assert environment["queue"].next_pending() is None

    assert (
        environment["queue"].get(task.id).state
        == RotationState.CANCELLED
    )


def test_version_binding_preserved(
    environment,
    manager,
):

    _, task = legacy_rotation(environment)

    binding = environment["versions"].bind(
        task.id
    )

    intervention = create_legacy_intervention(
        environment,
        task,
        ChallengeType.TOTP,
    )

    manager.dismiss_intervention(
        intervention.id,
        confirmed=True,
    )

    assert (
        environment["versions"].get(task.id)
        == binding
    )


def test_recovery_blocks_dismissal(
    environment,
    manager,
):

    _, task, intervention = deferred_rotation(
        environment
    )

    environment["journal"].stage(
        task.id,
        task.account_id,
        REPLACEMENT,
    )

    with pytest.raises(
        ManualRotationManagementError,
        match="Unresolved recovery",
    ):

        manager.dismiss_intervention(
            intervention.id,
            confirmed=True,
        )

    assert_unchanged(
        environment,
        task,
        intervention,
    )

    record = environment["journal"].get(
        task.id
    )

    assert (
        record.replacement_password.get_secret_value()
        == REPLACEMENT
    )


@pytest.mark.parametrize(
    "corrupted",
    [False, True],
)
def test_execution_claim_blocks_dismissal(
    environment,
    manager,
    corrupted,
):

    _, task, intervention = deferred_rotation(
        environment
    )

    insert_claim(
        environment,
        task,
        corrupted=corrupted,
    )

    with pytest.raises(
        ManualRotationManagementError,
        match="unresolved execution claim",
    ):

        manager.dismiss_intervention(
            intervention.id,
            confirmed=True,
        )

    assert_unchanged(
        environment,
        task,
        intervention,
    )


def test_locked_vault_blocks_dismissal(
    environment,
    manager,
):

    _, task, intervention = deferred_rotation(
        environment
    )

    environment["vault"].lock()

    with pytest.raises(
        ManualRotationManagementError,
        match="vault must be unlocked",
    ):

        manager.dismiss_intervention(
            intervention.id,
            confirmed=True,
        )


def test_execution_lock_blocks_dismissal(
    environment,
    manager,
):

    _, task, intervention = deferred_rotation(
        environment
    )

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ):

        with pytest.raises(
            ManualRotationManagementError
        ):

            manager.dismiss_intervention(
                intervention.id,
                confirmed=True,
            )

    assert_unchanged(
        environment,
        task,
        intervention,
    )


def test_missing_intervention_rejected(manager):

    with pytest.raises(
        ManualRotationManagementError,
        match="intervention not found",
    ):

        manager.dismiss_intervention(
            "missing-intervention",
            confirmed=True,
        )


@pytest.mark.parametrize(
    "identifier",
    [None, "", " ", True, 123, "x" * 257],
)
def test_invalid_identifier_rejected(
    manager,
    identifier,
):

    with pytest.raises(
        ManualRotationManagementError,
        match="Invalid rotation identifier",
    ):

        manager.dismiss_intervention(
            identifier,
            confirmed=True,
        )


def test_repeated_dismissal_rejected(
    environment,
    manager,
):

    _, task, intervention = deferred_rotation(
        environment
    )

    manager.dismiss_intervention(
        intervention.id,
        confirmed=True,
    )

    with pytest.raises(
        ManualRotationManagementError,
        match="already been resolved",
    ):

        manager.dismiss_intervention(
            intervention.id,
            confirmed=True,
        )


@pytest.mark.parametrize(
    "state",
    [
        state
        for state in RotationState
        if state != RotationState.DEFERRED
    ],
)
def test_non_deferred_task_rejected(
    environment,
    manager,
    state,
):

    _, task, intervention = deferred_rotation(
        environment
    )

    set_legacy_state(
        environment,
        task.id,
        state,
    )

    with pytest.raises(
        ManualRotationManagementError,
        match="not deferred",
    ):

        manager.dismiss_intervention(
            intervention.id,
            confirmed=True,
        )

    assert (
        environment["queue"].get(task.id).state
        == state
    )


def test_corrupted_intervention_rejected(
    environment,
    manager,
):

    _, task, intervention = deferred_rotation(
        environment
    )

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            """
            UPDATE authentication_interventions
            SET encrypted_data = ?
            WHERE id = ?
            """,
            (b"invalid", intervention.id),
        )

    with pytest.raises(
        ManualRotationManagementError
    ):

        manager.dismiss_intervention(
            intervention.id,
            confirmed=True,
        )

    assert (
        environment["queue"].get(task.id).state
        == RotationState.DEFERRED
    )


def test_corrupted_credential_rejected(
    environment,
    manager,
):

    credential, task, intervention = (
        deferred_rotation(environment)
    )

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            """
            UPDATE credentials
            SET encrypted_data = ?
            WHERE id = ?
            """,
            (b"invalid", credential.id),
        )

    with pytest.raises(
        ManualRotationManagementError,
        match="policy could not be authenticated",
    ):

        manager.dismiss_intervention(
            intervention.id,
            confirmed=True,
        )

    assert_unchanged(
        environment,
        task,
        intervention,
    )


def test_missing_credential_rejected(
    environment,
    manager,
):

    credential, task, intervention = (
        deferred_rotation(environment)
    )

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            "DELETE FROM credentials WHERE id = ?",
            (credential.id,),
        )

    with pytest.raises(
        ManualRotationManagementError
    ):

        manager.dismiss_intervention(
            intervention.id,
            confirmed=True,
        )

    assert_unchanged(
        environment,
        task,
        intervention,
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
def test_recovery_intervention_cannot_be_dismissed(
    environment,
    manager,
    stage,
):

    _, task, original = deferred_rotation(
        environment
    )

    intervention = replace(
        original,
        stage=stage,
        disposition=ChallengeDisposition.RECOVERY,
    )

    data = encrypt_intervention(
        environment["journal"]._require_key(),
        intervention,
    )

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            """
            UPDATE authentication_interventions
            SET encrypted_data = ?
            WHERE id = ?
            """,
            (data, original.id),
        )

    with pytest.raises(
        ManualRotationManagementError,
        match="different reconciliation workflow",
    ):

        manager.dismiss_intervention(
            original.id,
            confirmed=True,
        )

    assert_unchanged(
        environment,
        task,
        intervention,
    )


def test_duplicate_pending_intervention_rejected(
    environment,
    manager,
):

    _, task, original = deferred_rotation(
        environment
    )

    duplicate = create_intervention(
        task.id,
        task.account_id,
        ChallengeType.CAPTCHA,
        ChallengeStage.LOGIN,
        RotationMode.UNATTENDED,
    )

    data = encrypt_intervention(
        environment["journal"]._require_key(),
        duplicate,
    )

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            """
            INSERT INTO authentication_interventions (
                id, task_id, account_id, encrypted_data
            )
            VALUES (?, ?, ?, ?)
            """,
            (
                duplicate.id,
                duplicate.task_id,
                duplicate.account_id,
                data,
            ),
        )

    with pytest.raises(
        ManualRotationManagementError,
        match="consistency check failed",
    ):

        manager.dismiss_intervention(
            original.id,
            confirmed=True,
        )

    assert_unchanged(
        environment,
        task,
        original,
    )


def test_failed_final_validation_rolls_back_changes(
    environment,
    manager,
):

    _, task, intervention = deferred_rotation(
        environment
    )

    from vaultrotate.storage.intervention_integrity import (
        inspect_intervention_integrity,
        InterventionIntegrityReport,
        InterventionIntegrityIssue,
    )

    invalid_report = InterventionIntegrityReport(
        total_records=1,
        pending_records=0,
        issues=(
            InterventionIntegrityIssue(
                task_id=task.id,
                account_id=task.account_id,
                message="Simulated integrity failure.",
            ),
        ),
    )

    calls = 0

    def simulated_integrity(
        connection,
        key,
        tasks,
    ):

        nonlocal calls

        calls += 1

        if calls == 2:

            return invalid_report

        return inspect_intervention_integrity(
            connection,
            key,
            tasks,
        )

    with patch(
        "vaultrotate.core.manual_rotation_management."
        "inspect_intervention_integrity",
        side_effect=simulated_integrity,
    ):

        with pytest.raises(
            ManualRotationManagementError,
            match="Final intervention consistency",
        ):

            manager.dismiss_intervention(
                intervention.id,
                confirmed=True,
            )

    assert calls == 2

    assert_unchanged(
        environment,
        task,
        intervention,
    )


def test_result_excludes_passwords(
    environment,
    manager,
):

    _, task, intervention = deferred_rotation(
        environment
    )

    result = manager.dismiss_intervention(
        intervention.id,
        confirmed=True,
    )

    assert PASSWORD not in repr(result)

    assert REPLACEMENT not in repr(result)
