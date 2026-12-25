from dataclasses import FrozenInstanceError

import pytest

from pydantic import SecretStr

from test_batch_rotation import environment, MASTER

from vaultrotate.core.rotation import RotationState

from vaultrotate.core.manual_recovery import (
    ManualRecoveryError,
    ManualRecoveryOutcome,
    ManualRecoveryRequest,
    ManualRecoveryResult,
    RECOVERABLE_STATES,
)

from vaultrotate.storage.manual_recovery_authorization import (
    require_manual_recovery_authorization,
)

from vaultrotate.storage.execution_transaction import (
    execution_transaction,
)

from vaultrotate.storage.rotation_lock import (
    rotation_execution_lock,
)


DUMMY_NEW_PASSWORD = "Dummy-Manual-Password!2026"


def make_request():

    return ManualRecoveryRequest(
        task_id="dummy-task",
        outcome=ManualRecoveryOutcome.ORIGINAL_CONFIRMED,
        confirmed=True,
    )


@pytest.mark.parametrize(
    "outcome",
    [
        ManualRecoveryOutcome.ORIGINAL_CONFIRMED,
        ManualRecoveryOutcome.REPLACEMENT_CONFIRMED,
        ManualRecoveryOutcome.MANUALLY_RESET,
    ],
)
def test_confirmed_recovery_outcomes(outcome):

    request = ManualRecoveryRequest(
        task_id="dummy-task",
        outcome=outcome,
        confirmed=True,
        new_password=(
            SecretStr(DUMMY_NEW_PASSWORD)
            if outcome == ManualRecoveryOutcome.MANUALLY_RESET
            else None
        ),
    )

    assert request.can_reconcile

    request.require_confirmation()


def test_unknown_outcome_cannot_reconcile():

    request = ManualRecoveryRequest(
        task_id="dummy-task",
        outcome=ManualRecoveryOutcome.UNKNOWN,
        confirmed=True,
    )

    assert not request.can_reconcile

    with pytest.raises(ManualRecoveryError):

        request.require_confirmation()


def test_unconfirmed_outcome_cannot_reconcile():

    request = ManualRecoveryRequest(
        task_id="dummy-task",
        outcome=ManualRecoveryOutcome.ORIGINAL_CONFIRMED,
    )

    assert not request.can_reconcile

    with pytest.raises(ManualRecoveryError):

        request.require_confirmation()


@pytest.mark.parametrize(
    "confirmed",
    [None, 1, 0, "yes", "True"],
)
def test_confirmation_requires_boolean(confirmed):

    with pytest.raises(ManualRecoveryError):

        ManualRecoveryRequest(
            task_id="dummy-task",
            outcome=ManualRecoveryOutcome.ORIGINAL_CONFIRMED,
            confirmed=confirmed,
        )


@pytest.mark.parametrize(
    "task_id",
    [None, "", " ", True, 123, "x" * 257],
)
def test_invalid_task_identifiers(task_id):

    with pytest.raises(ManualRecoveryError):

        ManualRecoveryRequest(
            task_id=task_id,
            outcome=ManualRecoveryOutcome.ORIGINAL_CONFIRMED,
        )


@pytest.mark.parametrize(
    "outcome",
    [None, True, 1, "original", "unknown"],
)
def test_invalid_outcomes(outcome):

    with pytest.raises(ManualRecoveryError):

        ManualRecoveryRequest(
            task_id="dummy-task",
            outcome=outcome,
        )


@pytest.mark.parametrize(
    "password",
    [
        None,
        "",
        "plaintext-password",
        SecretStr(""),
        SecretStr("x" * 16385),
        SecretStr("\ud800"),
    ],
)
def test_invalid_manually_reset_passwords(password):

    with pytest.raises(ManualRecoveryError):

        ManualRecoveryRequest(
            task_id="dummy-task",
            outcome=ManualRecoveryOutcome.MANUALLY_RESET,
            confirmed=True,
            new_password=password,
        )


@pytest.mark.parametrize(
    "outcome",
    [
        ManualRecoveryOutcome.ORIGINAL_CONFIRMED,
        ManualRecoveryOutcome.REPLACEMENT_CONFIRMED,
        ManualRecoveryOutcome.UNKNOWN,
    ],
)
def test_unexpected_password_rejected(outcome):

    with pytest.raises(ManualRecoveryError):

        ManualRecoveryRequest(
            task_id="dummy-task",
            outcome=outcome,
            confirmed=True,
            new_password=SecretStr(
                DUMMY_NEW_PASSWORD
            ),
        )


def test_unicode_password_supported():

    request = ManualRecoveryRequest(
        task_id="dummy-task",
        outcome=ManualRecoveryOutcome.MANUALLY_RESET,
        confirmed=True,
        new_password=SecretStr("Dummy-Pässwörd-安全"),
    )

    assert request.can_reconcile


def test_password_hidden_from_representation():

    request = ManualRecoveryRequest(
        task_id="dummy-task",
        outcome=ManualRecoveryOutcome.MANUALLY_RESET,
        confirmed=True,
        new_password=SecretStr(
            DUMMY_NEW_PASSWORD
        ),
    )

    assert DUMMY_NEW_PASSWORD not in repr(request)


def test_request_is_immutable():

    request = make_request()

    with pytest.raises(FrozenInstanceError):

        request.confirmed = False


@pytest.mark.parametrize(
    "state",
    list(RotationState),
)
def test_recoverable_state_classification(state):

    expected = state in {
        RotationState.GENERATED,
        RotationState.RECOVERY_REQUIRED,
        RotationState.CHANGED,
        RotationState.VERIFIED,
    }

    assert (state in RECOVERABLE_STATES) == expected


def test_manual_recovery_is_not_automated_verification():

    result = ManualRecoveryResult(
        task_id="dummy-task",
        account_id="dummy-account",
        outcome=ManualRecoveryOutcome.REPLACEMENT_CONFIRMED,
        state=RotationState.COMPLETED,
        credential_updated=True,
        recovery_resolved=True,
    )

    assert result.user_confirmed

    assert not result.automatically_verified


def test_unresolved_recovery_is_not_confirmed():

    result = ManualRecoveryResult(
        task_id="dummy-task",
        account_id="dummy-account",
        outcome=ManualRecoveryOutcome.UNKNOWN,
        state=RotationState.RECOVERY_REQUIRED,
        credential_updated=False,
        recovery_resolved=False,
    )

    assert not result.user_confirmed

    assert not result.automatically_verified


def authorize(
    environment,
    password,
    request=None,
):

    journal = environment["journal"]

    vault = environment["vault"]

    if request is None:

        request = make_request()

    with rotation_execution_lock(
        environment["path"],
        vault=vault,
    ) as lease:

        with execution_transaction(
            journal,
            lease,
        ) as connection:

            require_manual_recovery_authorization(
                journal,
                connection,
                lease,
                request,
                password,
            )


def test_correct_master_password_authorized(
    environment,
):

    authorize(
        environment,
        SecretStr(MASTER),
    )


def test_wrong_master_password_rejected(
    environment,
):

    with pytest.raises(
        ManualRecoveryError,
        match="authentication failed",
    ):

        authorize(
            environment,
            SecretStr("Wrong-Dummy-Password!"),
        )


@pytest.mark.parametrize(
    "password",
    [
        None,
        "",
        "plaintext",
        True,
        123,
        SecretStr(""),
    ],
)
def test_invalid_master_password_rejected(
    environment,
    password,
):

    with pytest.raises(ManualRecoveryError):

        authorize(
            environment,
            password,
        )


def test_authorization_preserves_session(
    environment,
):

    vault = environment["vault"]

    previous = vault.session_snapshot()

    authorize(
        environment,
        SecretStr(MASTER),
    )

    assert vault.session_snapshot() == previous


def test_failed_authorization_preserves_session(
    environment,
):

    vault = environment["vault"]

    previous = vault.session_snapshot()

    with pytest.raises(ManualRecoveryError):

        authorize(
            environment,
            SecretStr("Wrong-Dummy-Password!"),
        )

    assert vault.session_snapshot() == previous


def test_authorization_requires_confirmation(
    environment,
):

    request = ManualRecoveryRequest(
        task_id="dummy-task",
        outcome=ManualRecoveryOutcome.ORIGINAL_CONFIRMED,
        confirmed=False,
    )

    with pytest.raises(
        ManualRecoveryError,
        match="confirmed password outcome",
    ):

        authorize(
            environment,
            SecretStr(MASTER),
            request,
        )


def test_authorization_rejects_unknown_outcome(
    environment,
):

    request = ManualRecoveryRequest(
        task_id="dummy-task",
        outcome=ManualRecoveryOutcome.UNKNOWN,
        confirmed=True,
    )

    with pytest.raises(ManualRecoveryError):

        authorize(
            environment,
            SecretStr(MASTER),
            request,
        )


def test_authorization_requires_active_transaction(
    environment,
):

    journal = environment["journal"]

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ) as lease:

        with journal._connection() as connection:

            assert not connection.in_transaction

            with pytest.raises(
                ManualRecoveryError,
                match="active transaction",
            ):

                require_manual_recovery_authorization(
                    journal,
                    connection,
                    lease,
                    make_request(),
                    SecretStr(MASTER),
                )


def test_authorization_requires_execution_ownership(
    environment,
):

    journal = environment["journal"]

    with journal._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        with pytest.raises(ManualRecoveryError):

            require_manual_recovery_authorization(
                journal,
                connection,
                None,
                make_request(),
                SecretStr(MASTER),
            )


@pytest.mark.parametrize(
    "name",
    ["salt", "verifier"],
)
def test_corrupted_metadata_rejected(
    environment,
    name,
):

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            """
            UPDATE metadata
            SET value = ?
            WHERE name = ?
            """,
            (b"invalid", name),
        )

    with pytest.raises(ManualRecoveryError):

        authorize(
            environment,
            SecretStr(MASTER),
        )


@pytest.mark.parametrize(
    "name",
    ["salt", "verifier"],
)
def test_missing_metadata_rejected(
    environment,
    name,
):

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            "DELETE FROM metadata WHERE name = ?",
            (name,),
        )

    with pytest.raises(ManualRecoveryError):

        authorize(
            environment,
            SecretStr(MASTER),
        )


def test_authorization_does_not_modify_vault(
    environment,
):

    journal = environment["journal"]

    def snapshot():

        with journal._connection() as connection:

            return tuple(connection.iterdump())

    before = snapshot()

    authorize(
        environment,
        SecretStr(MASTER),
    )

    assert snapshot() == before


def test_authentication_error_excludes_password(
    environment,
):

    wrong = "Wrong-Dummy-Password!"

    with pytest.raises(
        ManualRecoveryError
    ) as error:

        authorize(
            environment,
            SecretStr(wrong),
        )

    assert wrong not in str(error.value)

    assert MASTER not in str(error.value)
