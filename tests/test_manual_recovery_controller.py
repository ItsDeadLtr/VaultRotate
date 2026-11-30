from unittest.mock import patch

import pytest

from pydantic import SecretStr

from test_batch_rotation import (
    environment,
    MASTER,
)

from test_manual_rotation_management import (
    legacy_rotation,
    insert_claim,
)

from test_lifecycle_account_policy import (
    set_legacy_state,
)

from test_queue_policy_filtering import (
    PASSWORD,
    REPLACEMENT,
)

from vaultrotate.core.rotation import (
    RotationState,
)

from vaultrotate.core.manual_recovery import (
    ManualRecoveryOutcome,
    ManualRecoveryRequest,
    ManualRecoveryError,
    RECOVERABLE_STATES,
)

from vaultrotate.core.manual_recovery_controller import (
    ManualRecoveryController,
)

from vaultrotate.core.account_classification import (
    AccountCategory,
)

from vaultrotate.storage.manual_recovery_history import (
    read_history,
)

from vaultrotate.storage.credential_version import (
    fingerprint_ciphertext,
)

from vaultrotate.storage.backup_rotation_integrity import (
    verify_rotation_integrity,
)

from vaultrotate.storage.rotation_lock import (
    rotation_execution_lock,
)


RESET_PASSWORD = "Dummy-Manual-Reset!2026"

MANUAL = RotationState.MANUALLY_RECONCILED


@pytest.fixture
def controller(environment):

    return ManualRecoveryController(
        environment["journal"],
        environment["queue"]._repository,
        environment["versions"],
    )


def interrupted_rotation(
    environment,
    state=RotationState.RECOVERY_REQUIRED,
    url="https://chase.com",
    replacement=REPLACEMENT,
    **kwargs,
):

    credential, task = legacy_rotation(
        environment,
        url,
        **kwargs,
    )

    environment["versions"].bind(
        task.id
    )

    environment["journal"].stage(
        task.id,
        task.account_id,
        replacement,
    )

    set_legacy_state(
        environment,
        task.id,
        state,
    )

    task = environment["queue"].get(
        task.id
    )

    return credential, task


def make_request(
    task,
    outcome=ManualRecoveryOutcome.ORIGINAL_CONFIRMED,
    confirmed=True,
    password=None,
):

    return ManualRecoveryRequest(
        task_id=task.id,
        outcome=outcome,
        confirmed=confirmed,
        new_password=(
            SecretStr(password)
            if password is not None
            else None
        ),
    )


def reconcile(
    controller,
    task,
    outcome=ManualRecoveryOutcome.ORIGINAL_CONFIRMED,
    password=None,
    confirmed=True,
    master=MASTER,
):

    request = make_request(
        task,
        outcome,
        confirmed,
        password,
    )

    return controller.reconcile(
        request,
        master_password=SecretStr(master),
        review=controller.review(task.id),
    )


def snapshot(environment):

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN")

        return tuple(connection.iterdump())


def credential_ciphertext(
    environment,
    account_id,
):

    with environment["journal"]._connection() as connection:

        return connection.execute(
            """
            SELECT encrypted_data
            FROM credentials
            WHERE id = ?
            """,
            (account_id,),
        ).fetchone()[0]


def recovery_ciphertext(
    environment,
    task_id,
):

    with environment["journal"]._connection() as connection:

        return connection.execute(
            """
            SELECT encrypted_data
            FROM recovery_journal
            WHERE task_id = ?
            """,
            (task_id,),
        ).fetchone()[0]


def history_for(environment, task_id):

    journal = environment["journal"]

    with journal._connection() as connection:

        connection.execute("BEGIN")

        return read_history(
            connection,
            journal._require_key(),
            task_id,
        )


@pytest.mark.parametrize(
    "state",
    list(RECOVERABLE_STATES),
)
@pytest.mark.parametrize(
    "outcome,expected_password",
    [
        (
            ManualRecoveryOutcome.ORIGINAL_CONFIRMED,
            PASSWORD,
        ),
        (
            ManualRecoveryOutcome.REPLACEMENT_CONFIRMED,
            REPLACEMENT,
        ),
        (
            ManualRecoveryOutcome.MANUALLY_RESET,
            RESET_PASSWORD,
        ),
    ],
)
def test_manual_recovery_outcomes(
    environment,
    controller,
    state,
    outcome,
    expected_password,
):

    credential, task = interrupted_rotation(
        environment,
        state,
    )

    original = credential_ciphertext(
        environment,
        credential.id,
    )

    recovery = recovery_ciphertext(
        environment,
        task.id,
    )

    result = reconcile(
        controller,
        task,
        outcome,
        password=(
            RESET_PASSWORD
            if outcome == ManualRecoveryOutcome.MANUALLY_RESET
            else None
        ),
    )

    assert result.state == MANUAL

    assert result.user_confirmed

    assert not result.automatically_verified

    assert result.recovery_resolved

    assert result.task_id == task.id

    assert result.account_id == credential.id

    assert result.credential_updated == (
        expected_password != PASSWORD
    )

    stored = environment["store"].get(
        credential.id
    )

    assert (
        stored.password.get_secret_value()
        == expected_password
    )

    assert (
        stored.model_dump(
            exclude={"password", "updated_at"}
        )
        == credential.model_dump(
            exclude={"password", "updated_at"}
        )
    )

    assert environment["journal"].count() == 0

    assert (
        environment["queue"].get(task.id).state
        == MANUAL
    )

    assert environment["store"].get_protection(
        credential.id
    ).can_edit

    history = history_for(
        environment,
        task.id,
    )

    assert history.outcome == outcome

    assert history.previous_state == state

    assert history.original_fingerprint == (
        fingerprint_ciphertext(original)
    )

    assert history.recovery_fingerprint == (
        fingerprint_ciphertext(recovery)
    )

    current = credential_ciphertext(
        environment,
        credential.id,
    )

    assert history.resulting_fingerprint == (
        fingerprint_ciphertext(current)
    )

    assert history.credential_updated == (
        result.credential_updated
    )

    if not result.credential_updated:

        assert original == current


@pytest.mark.parametrize(
    "url",
    [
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
    ],
)
def test_restricted_account_recovery(
    environment,
    controller,
    url,
):

    _, task = interrupted_rotation(
        environment,
        url=url,
    )

    result = reconcile(
        controller,
        task,
    )

    assert result.state == MANUAL


def test_unsupported_account_recovery(
    environment,
    controller,
):

    _, task = interrupted_rotation(
        environment,
        url="https://example.com",
        category=AccountCategory.GENERAL,
    )

    result = reconcile(
        controller,
        task,
    )

    assert result.state == MANUAL


def test_user_restricted_account_recovery(
    environment,
    controller,
):

    _, task = interrupted_rotation(
        environment,
        url="https://example.com",
        category=AccountCategory.GENERAL,
        manual_only=True,
    )

    assert reconcile(
        controller,
        task,
    ).state == MANUAL


def test_unknown_outcome_preserves_database(
    environment,
    controller,
):

    _, task = interrupted_rotation(
        environment
    )

    before = snapshot(environment)

    with pytest.raises(ManualRecoveryError):

        reconcile(
            controller,
            task,
            ManualRecoveryOutcome.UNKNOWN,
        )

    assert snapshot(environment) == before


def test_unconfirmed_outcome_preserves_database(
    environment,
    controller,
):

    _, task = interrupted_rotation(
        environment
    )

    before = snapshot(environment)

    with pytest.raises(ManualRecoveryError):

        reconcile(
            controller,
            task,
            confirmed=False,
        )

    assert snapshot(environment) == before


def test_wrong_master_password_preserves_database(
    environment,
    controller,
):

    _, task = interrupted_rotation(
        environment
    )

    before = snapshot(environment)

    with pytest.raises(
        ManualRecoveryError,
        match="authentication failed",
    ):

        reconcile(
            controller,
            task,
            master="Wrong-Dummy-Master-Password",
        )

    assert snapshot(environment) == before


@pytest.mark.parametrize(
    "state",
    [
        state
        for state in RotationState
        if state not in RECOVERABLE_STATES
    ],
)
def test_unsupported_states_preserve_database(
    environment,
    controller,
    state,
):

    _, task = interrupted_rotation(
        environment,
        state,
    )

    before = snapshot(environment)

    with pytest.raises(
        ManualRecoveryError,
        match="does not permit",
    ):

        reconcile(
            controller,
            task,
        )

    assert snapshot(environment) == before


def test_original_confirmation_preserves_ciphertext(
    environment,
    controller,
):

    credential, task = interrupted_rotation(
        environment
    )

    before = credential_ciphertext(
        environment,
        credential.id,
    )

    result = reconcile(
        controller,
        task,
    )

    assert not result.credential_updated

    assert credential_ciphertext(
        environment,
        credential.id,
    ) == before


def test_equal_replacement_does_not_reencrypt(
    environment,
    controller,
):

    credential, task = interrupted_rotation(
        environment,
        replacement=PASSWORD,
    )

    before = credential_ciphertext(
        environment,
        credential.id,
    )

    result = reconcile(
        controller,
        task,
        ManualRecoveryOutcome.REPLACEMENT_CONFIRMED,
    )

    assert not result.credential_updated

    assert credential_ciphertext(
        environment,
        credential.id,
    ) == before


def test_equal_reset_does_not_reencrypt(
    environment,
    controller,
):

    credential, task = interrupted_rotation(
        environment
    )

    before = credential_ciphertext(
        environment,
        credential.id,
    )

    result = reconcile(
        controller,
        task,
        ManualRecoveryOutcome.MANUALLY_RESET,
        password=PASSWORD,
    )

    assert not result.credential_updated

    assert credential_ciphertext(
        environment,
        credential.id,
    ) == before


@pytest.mark.parametrize(
    "corrupted",
    [False, True],
)
def test_execution_claim_blocks_recovery(
    environment,
    controller,
    corrupted,
):

    _, task = interrupted_rotation(
        environment
    )

    insert_claim(
        environment,
        task,
        corrupted=corrupted,
    )

    before = snapshot(environment)

    with pytest.raises(
        ManualRecoveryError,
        match="unresolved execution claim",
    ):

        reconcile(
            controller,
            task,
        )

    assert snapshot(environment) == before


def test_missing_recovery_record(
    environment,
    controller,
):

    _, task = interrupted_rotation(
        environment
    )

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            """
            DELETE FROM recovery_journal
            WHERE task_id = ?
            """,
            (task.id,),
        )

    before = snapshot(environment)

    with pytest.raises(
        ManualRecoveryError,
        match="exactly one recovery record",
    ):

        reconcile(
            controller,
            task,
        )

    assert snapshot(environment) == before


def test_corrupted_recovery_record(
    environment,
    controller,
):

    _, task = interrupted_rotation(
        environment
    )

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            """
            UPDATE recovery_journal
            SET encrypted_data = ?
            WHERE task_id = ?
            """,
            (b"invalid", task.id),
        )

    before = snapshot(environment)

    with pytest.raises(ManualRecoveryError):

        reconcile(
            controller,
            task,
        )

    assert snapshot(environment) == before


def test_recovery_identity_mismatch(
    environment,
    controller,
):

    _, task = interrupted_rotation(
        environment
    )

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            """
            UPDATE recovery_journal
            SET account_id = ?
            WHERE task_id = ?
            """,
            ("different-account", task.id),
        )

    before = snapshot(environment)

    with pytest.raises(
        ManualRecoveryError,
        match="identity mismatch",
    ):

        reconcile(
            controller,
            task,
        )

    assert snapshot(environment) == before


@pytest.mark.parametrize(
    "missing",
    [False, True],
)
def test_invalid_version_binding_blocks_recovery(
    environment,
    controller,
    missing,
):

    _, task = interrupted_rotation(
        environment
    )

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        if missing:

            connection.execute(
                """
                DELETE FROM rotation_versions
                WHERE task_id = ?
                """,
                (task.id,),
            )

        else:

            connection.execute(
                """
                UPDATE rotation_versions
                SET authentication_tag = ?
                WHERE task_id = ?
                """,
                (b"invalid", task.id),
            )

    before = snapshot(environment)

    with pytest.raises(ManualRecoveryError):

        reconcile(
            controller,
            task,
        )

    assert snapshot(environment) == before


@pytest.mark.parametrize(
    "missing",
    [False, True],
)
def test_invalid_credential_blocks_recovery(
    environment,
    controller,
    missing,
):

    credential, task = interrupted_rotation(
        environment
    )

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        if missing:

            connection.execute(
                """
                DELETE FROM credentials
                WHERE id = ?
                """,
                (credential.id,),
            )

        else:

            connection.execute(
                """
                UPDATE credentials
                SET encrypted_data = ?
                WHERE id = ?
                """,
                (b"invalid", credential.id),
            )

    before = snapshot(environment)

    with pytest.raises(ManualRecoveryError):

        reconcile(
            controller,
            task,
        )

    assert snapshot(environment) == before


def test_execution_lock_blocks_recovery(
    environment,
    controller,
):

    _, task = interrupted_rotation(
        environment
    )

    before = snapshot(environment)

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ):

        with pytest.raises(ManualRecoveryError):

            reconcile(
                controller,
                task,
            )

    assert snapshot(environment) == before


def test_locked_vault_blocks_recovery(
    environment,
    controller,
):

    _, task = interrupted_rotation(
        environment
    )

    environment["vault"].lock()

    with pytest.raises(
        ManualRecoveryError,
        match="vault must be unlocked",
    ):

        reconcile(
            controller,
            task,
        )


def test_repeated_recovery_rejected(
    environment,
    controller,
):

    _, task = interrupted_rotation(
        environment
    )

    reconcile(
        controller,
        task,
    )

    before = snapshot(environment)

    with pytest.raises(ManualRecoveryError):

        reconcile(
            controller,
            task,
        )

    assert snapshot(environment) == before


def test_original_version_binding_preserved(
    environment,
    controller,
):

    _, task = interrupted_rotation(
        environment
    )

    binding = environment["versions"].get(
        task.id
    )

    reconcile(
        controller,
        task,
        ManualRecoveryOutcome.REPLACEMENT_CONFIRMED,
    )

    assert environment["versions"].get(
        task.id
    ) == binding


@pytest.mark.parametrize(
    "outcome,password",
    [
        (
            ManualRecoveryOutcome.ORIGINAL_CONFIRMED,
            None,
        ),
        (
            ManualRecoveryOutcome.REPLACEMENT_CONFIRMED,
            None,
        ),
        (
            ManualRecoveryOutcome.MANUALLY_RESET,
            RESET_PASSWORD,
        ),
    ],
)
def test_history_failure_rolls_back_everything(
    environment,
    controller,
    outcome,
    password,
):

    _, task = interrupted_rotation(
        environment
    )

    before = snapshot(environment)

    from vaultrotate.storage.manual_recovery_history import (
        ManualRecoveryHistoryError,
    )

    with patch(
        "vaultrotate.core.manual_recovery_controller."
        "insert_history",
        side_effect=ManualRecoveryHistoryError(
            "Simulated history failure."
        ),
    ):

        with pytest.raises(ManualRecoveryError):

            reconcile(
                controller,
                task,
                outcome,
                password=password,
            )

    assert snapshot(environment) == before


def test_final_validation_failure_rolls_back_everything(
    environment,
    controller,
):

    _, task = interrupted_rotation(
        environment
    )

    before = snapshot(environment)

    with patch.object(
        controller,
        "_validate_final_state",
        side_effect=ManualRecoveryError(
            "Simulated final validation failure."
        ),
    ):

        with pytest.raises(ManualRecoveryError):

            reconcile(
                controller,
                task,
                ManualRecoveryOutcome.REPLACEMENT_CONFIRMED,
            )

    assert snapshot(environment) == before


def test_reconciled_database_passes_backup_integrity(
    environment,
    controller,
):

    _, task = interrupted_rotation(
        environment
    )

    reconcile(
        controller,
        task,
        ManualRecoveryOutcome.REPLACEMENT_CONFIRMED,
    )

    journal = environment["journal"]

    with journal._connection() as connection:

        connection.execute("BEGIN")

        report = verify_rotation_integrity(
            connection,
            journal._require_key(),
        )

    assert not report.requires_attention

    assert report.recovery_records == 0


def test_reconciler_accepts_completed_manual_recovery(
    environment,
    controller,
):

    _, task = interrupted_rotation(
        environment
    )

    reconcile(
        controller,
        task,
        ManualRecoveryOutcome.REPLACEMENT_CONFIRMED,
    )

    report = environment["reconciler"].inspect()

    assert not report.requires_attention


def test_manual_recovery_statistics(
    environment,
    controller,
):

    _, task = interrupted_rotation(
        environment
    )

    reconcile(
        controller,
        task,
    )

    statistics = environment["queue"].statistics()

    assert statistics.manually_reconciled == 1

    assert statistics.completed == 0

    assert statistics.recovery_required == 0


def test_result_and_history_exclude_passwords(
    environment,
    controller,
):

    _, task = interrupted_rotation(
        environment
    )

    result = reconcile(
        controller,
        task,
        ManualRecoveryOutcome.MANUALLY_RESET,
        password=RESET_PASSWORD,
    )

    history = history_for(
        environment,
        task.id,
    )

    for secret in (
        PASSWORD,
        REPLACEMENT,
        RESET_PASSWORD,
        MASTER,
    ):

        assert secret not in repr(result)

        assert secret not in repr(history)


def test_recovery_preserves_vault_session(
    environment,
    controller,
):

    _, task = interrupted_rotation(
        environment
    )

    vault = environment["vault"]

    before = vault.session_snapshot()

    reconcile(
        controller,
        task,
    )

    assert vault.session_snapshot() == before
