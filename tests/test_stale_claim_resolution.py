from dataclasses import replace
from unittest.mock import patch

import pytest

from pydantic import SecretStr

from test_batch_rotation import (
    environment,
    MASTER,
)

from test_stale_claim_inspection import (
    pending_claim,
    recovery_claim,
)

from test_manual_recovery_controller import (
    snapshot,
    history_for,
)

from test_lifecycle_account_policy import (
    set_legacy_state,
)

from test_queue_policy_filtering import (
    PASSWORD,
    REPLACEMENT,
)

from vaultrotate.core.rotation import RotationState

from vaultrotate.core.manual_recovery import (
    ManualRecoveryOutcome,
    ManualRecoveryRequest,
    RECOVERABLE_STATES,
)

from vaultrotate.core.stale_claim_resolution import (
    StaleClaimResolutionController,
    StaleClaimResolutionError,
    fingerprint_database_snapshot,
)

from vaultrotate.storage.claim_resolution_history import (
    ClaimResolutionOutcome,
    ClaimResolutionHistoryError,
    read_resolution,
)

from vaultrotate.storage.execution_claim import (
    decrypt_claim,
)

from vaultrotate.storage.rotation_lock import (
    rotation_execution_lock,
)


RESET_PASSWORD = "Dummy-Stale-Recovery!2026"


@pytest.fixture
def controller(environment):

    return StaleClaimResolutionController(
        environment["journal"],
        environment["queue"]._repository,
        environment["versions"],
    )


def resolve(
    controller,
    review,
    *,
    request=None,
    confirmed=True,
    master=MASTER,
):

    return controller.resolve(
        review,
        master_password=SecretStr(master),
        confirmed=confirmed,
        recovery_request=request,
    )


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


def claim_for(environment):

    journal = environment["journal"]

    with journal._connection() as connection:

        connection.execute("BEGIN")

        row = connection.execute(
            """
            SELECT encrypted_data
            FROM execution_claims
            WHERE id = 1
            """
        ).fetchone()

        if row is None:

            return None

        return decrypt_claim(
            journal._require_key(),
            row[0],
        )


def claim_history_for(
    environment,
    execution_id,
):

    journal = environment["journal"]

    with journal._connection() as connection:

        connection.execute("BEGIN")

        return read_resolution(
            connection,
            journal._require_key(),
            execution_id,
        )


def test_review_preserves_database(
    environment,
    controller,
):

    pending_claim(environment)

    before = snapshot(environment)

    review = controller.review()

    assert review.can_request_resolution

    assert len(review.database_fingerprint) == 64

    assert snapshot(environment) == before


def test_review_fingerprint_is_stable(
    environment,
    controller,
):

    pending_claim(environment)

    first = controller.review()

    second = controller.review()

    assert first.report == second.report

    assert (
        first.database_fingerprint
        == second.database_fingerprint
    )

    assert first.session_epoch == second.session_epoch

    assert first.authentication_tag

    assert second.authentication_tag

    assert first.issued_at_ns <= second.issued_at_ns


def test_no_claim_cannot_be_resolved(
    environment,
    controller,
):

    review = controller.review()

    assert not review.can_request_resolution

    with pytest.raises(StaleClaimResolutionError):

        resolve(controller, review)


def test_pending_claim_resolution(
    environment,
    controller,
):

    credential, task = pending_claim(
        environment
    )

    claim = claim_for(environment)

    original = environment["store"].get(
        credential.id
    )

    result = resolve(
        controller,
        controller.review(),
    )

    assert result.claim_resolved

    assert result.state == RotationState.CANCELLED

    assert result.outcome == (
        ClaimResolutionOutcome.PENDING_CANCELLED
    )

    assert not result.automatically_verified

    assert claim_for(environment) is None

    assert environment["journal"].count() == 0

    assert (
        environment["queue"].get(task.id).state
        == RotationState.CANCELLED
    )

    assert (
        environment["store"].get(credential.id)
        == original
    )

    history = claim_history_for(
        environment,
        claim.execution_id,
    )

    assert history.task_id == task.id

    assert history.account_id == credential.id

    assert history.outcome == result.outcome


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
def test_password_recovery_claim_resolution(
    environment,
    controller,
    state,
    outcome,
    expected_password,
):

    credential, task = recovery_claim(
        environment,
        state,
    )

    claim = claim_for(environment)

    request = make_request(
        task,
        outcome,
        password=(
            RESET_PASSWORD
            if outcome == ManualRecoveryOutcome.MANUALLY_RESET
            else None
        ),
    )

    result = resolve(
        controller,
        controller.review(),
        request=request,
    )

    assert result.claim_resolved

    assert result.state == (
        RotationState.MANUALLY_RECONCILED
    )

    assert result.outcome == (
        ClaimResolutionOutcome.PASSWORD_RECONCILED
    )

    assert result.password_recovery is not None

    assert result.password_recovery.user_confirmed

    assert not result.automatically_verified

    assert claim_for(environment) is None

    assert environment["journal"].count() == 0

    stored = environment["store"].get(
        credential.id
    )

    assert (
        stored.password.get_secret_value()
        == expected_password
    )

    assert (
        history_for(environment, task.id).outcome
        == outcome
    )

    claim_history = claim_history_for(
        environment,
        claim.execution_id,
    )

    assert claim_history.outcome == (
        ClaimResolutionOutcome.PASSWORD_RECONCILED
    )


def test_completed_claim_preserves_task(
    environment,
    controller,
):

    credential, task = pending_claim(
        environment
    )

    set_legacy_state(
        environment,
        task.id,
        RotationState.COMPLETED,
    )

    before = environment["queue"].get(
        task.id
    )

    original = environment["store"].get(
        credential.id
    )

    claim = claim_for(environment)

    result = resolve(
        controller,
        controller.review(),
    )

    assert result.state == RotationState.COMPLETED

    assert result.outcome == (
        ClaimResolutionOutcome.COMPLETED_PRESERVED
    )

    assert environment["queue"].get(task.id) == before

    assert (
        environment["store"].get(credential.id)
        == original
    )

    assert claim_for(environment) is None

    assert claim_history_for(
        environment,
        claim.execution_id,
    ) is not None


@pytest.mark.parametrize(
    "confirmation",
    [False, None, 1, "yes"],
)
def test_explicit_confirmation_required(
    environment,
    controller,
    confirmation,
):

    pending_claim(environment)

    review = controller.review()

    before = snapshot(environment)

    with pytest.raises(StaleClaimResolutionError):

        resolve(
            controller,
            review,
            confirmed=confirmation,
        )

    assert snapshot(environment) == before


def test_wrong_master_password(
    environment,
    controller,
):

    pending_claim(environment)

    review = controller.review()

    before = snapshot(environment)

    with pytest.raises(StaleClaimResolutionError):

        resolve(
            controller,
            review,
            master="Wrong-Dummy-Master-Password",
        )

    assert snapshot(environment) == before


def test_missing_recovery_request(
    environment,
    controller,
):

    recovery_claim(environment)

    review = controller.review()

    before = snapshot(environment)

    with pytest.raises(StaleClaimResolutionError):

        resolve(controller, review)

    assert snapshot(environment) == before


def test_unknown_password_outcome(
    environment,
    controller,
):

    _, task = recovery_claim(
        environment
    )

    review = controller.review()

    before = snapshot(environment)

    request = make_request(
        task,
        ManualRecoveryOutcome.UNKNOWN,
    )

    with pytest.raises(StaleClaimResolutionError):

        resolve(
            controller,
            review,
            request=request,
        )

    assert snapshot(environment) == before


def test_unconfirmed_password_outcome(
    environment,
    controller,
):

    _, task = recovery_claim(
        environment
    )

    review = controller.review()

    before = snapshot(environment)

    request = make_request(
        task,
        confirmed=False,
    )

    with pytest.raises(StaleClaimResolutionError):

        resolve(
            controller,
            review,
            request=request,
        )

    assert snapshot(environment) == before


def test_wrong_recovery_task(
    environment,
    controller,
):

    _, task = recovery_claim(
        environment
    )

    review = controller.review()

    before = snapshot(environment)

    request = replace(
        make_request(task),
        task_id="different-task",
    )

    with pytest.raises(StaleClaimResolutionError):

        resolve(
            controller,
            review,
            request=request,
        )

    assert snapshot(environment) == before


def test_unexpected_password_request(
    environment,
    controller,
):

    _, task = pending_claim(
        environment
    )

    review = controller.review()

    before = snapshot(environment)

    with pytest.raises(StaleClaimResolutionError):

        resolve(
            controller,
            review,
            request=make_request(task),
        )

    assert snapshot(environment) == before


def test_changed_task_invalidates_review(
    environment,
    controller,
):

    _, task = pending_claim(
        environment
    )

    review = controller.review()

    set_legacy_state(
        environment,
        task.id,
        RotationState.COMPLETED,
    )

    before = snapshot(environment)

    with pytest.raises(
        StaleClaimResolutionError,
        match="records have changed",
    ):

        resolve(controller, review)

    assert snapshot(environment) == before


def test_changed_task_metadata_invalidates_review(
    environment,
    controller,
):

    _, task = pending_claim(
        environment
    )

    review = controller.review()

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            """
            UPDATE rotation_tasks
            SET risk_score = 17
            WHERE id = ?
            """,
            (task.id,),
        )

    before = snapshot(environment)

    with pytest.raises(StaleClaimResolutionError):

        resolve(controller, review)

    assert snapshot(environment) == before


def test_changed_recovery_invalidates_review(
    environment,
    controller,
):

    _, task = recovery_claim(
        environment
    )

    review = controller.review()

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            """
            UPDATE recovery_journal
            SET encrypted_data = ?
            WHERE task_id = ?
            """,
            (b"modified", task.id),
        )

    before = snapshot(environment)

    with pytest.raises(StaleClaimResolutionError):

        resolve(
            controller,
            review,
            request=make_request(task),
        )

    assert snapshot(environment) == before


def test_changed_session_invalidates_review(
    environment,
    controller,
):

    pending_claim(environment)

    review = controller.review()

    vault = environment["vault"]

    vault.lock()

    vault.unlock(MASTER)

    before = snapshot(environment)

    with pytest.raises(StaleClaimResolutionError):

        resolve(controller, review)

    assert snapshot(environment) == before


def test_modified_review_rejected(
    environment,
    controller,
):

    pending_claim(environment)

    review = controller.review()

    modified = replace(
        review,
        database_fingerprint="0" * 64,
    )

    before = snapshot(environment)

    with pytest.raises(StaleClaimResolutionError):

        resolve(controller, modified)

    assert snapshot(environment) == before


def test_active_execution_blocks_resolution(
    environment,
    controller,
):

    pending_claim(environment)

    review = controller.review()

    before = snapshot(environment)

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ):

        with pytest.raises(StaleClaimResolutionError):

            resolve(controller, review)

    assert snapshot(environment) == before


def test_repeated_resolution_rejected(
    environment,
    controller,
):

    pending_claim(environment)

    review = controller.review()

    resolve(controller, review)

    before = snapshot(environment)

    with pytest.raises(StaleClaimResolutionError):

        resolve(controller, review)

    assert snapshot(environment) == before


def test_pending_history_failure_rolls_back(
    environment,
    controller,
):

    pending_claim(environment)

    review = controller.review()

    before = snapshot(environment)

    with patch(
        "vaultrotate.core.stale_claim_resolution."
        "insert_resolution",
        side_effect=ClaimResolutionHistoryError(
            "Simulated history failure."
        ),
    ):

        with pytest.raises(StaleClaimResolutionError):

            resolve(controller, review)

    assert snapshot(environment) == before


@pytest.mark.parametrize(
    "outcome",
    [
        ManualRecoveryOutcome.ORIGINAL_CONFIRMED,
        ManualRecoveryOutcome.REPLACEMENT_CONFIRMED,
        ManualRecoveryOutcome.MANUALLY_RESET,
    ],
)
def test_password_history_failure_rolls_back(
    environment,
    controller,
    outcome,
):

    _, task = recovery_claim(
        environment
    )

    review = controller.review()

    before = snapshot(environment)

    request = make_request(
        task,
        outcome,
        password=(
            RESET_PASSWORD
            if outcome == ManualRecoveryOutcome.MANUALLY_RESET
            else None
        ),
    )

    with patch(
        "vaultrotate.core.stale_claim_resolution."
        "insert_resolution",
        side_effect=ClaimResolutionHistoryError(
            "Simulated claim history failure."
        ),
    ):

        with pytest.raises(StaleClaimResolutionError):

            resolve(
                controller,
                review,
                request=request,
            )

    assert snapshot(environment) == before

    assert claim_for(environment) is not None

    assert environment["journal"].count() == 1


def test_final_integrity_failure_rolls_back(
    environment,
    controller,
):

    pending_claim(environment)

    review = controller.review()

    before = snapshot(environment)

    with patch(
        "vaultrotate.core.stale_claim_resolution."
        "verify_rotation_integrity",
        side_effect=RuntimeError(
            "Simulated final validation failure."
        ),
    ):

        with pytest.raises(StaleClaimResolutionError):

            resolve(controller, review)

    assert snapshot(environment) == before


def test_review_does_not_expose_passwords(
    environment,
    controller,
):

    recovery_claim(environment)

    review = controller.review()

    for secret in (
        PASSWORD,
        REPLACEMENT,
        MASTER,
    ):

        assert secret not in repr(review)


def test_resolution_preserves_vault_session(
    environment,
    controller,
):

    pending_claim(environment)

    before = environment["vault"].session_snapshot()

    resolve(
        controller,
        controller.review(),
    )

    assert (
        environment["vault"].session_snapshot()
        == before
    )


def test_snapshot_requires_transaction(
    environment,
):

    with environment["journal"]._connection() as connection:

        with pytest.raises(
            StaleClaimResolutionError,
            match="active transaction",
        ):

            fingerprint_database_snapshot(connection)
