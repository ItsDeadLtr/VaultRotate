from dataclasses import replace
from unittest.mock import patch

import pytest

from pydantic import SecretStr

from test_batch_rotation import (
    environment,
    MASTER,
)

from test_manual_recovery_controller import (
    controller,
    interrupted_rotation,
    make_request,
    snapshot,
)

from test_queue_policy_filtering import (
    PASSWORD,
    REPLACEMENT,
)

from test_authenticated_claim_reviews import CLOCK

from vaultrotate.core.rotation import RotationState

from vaultrotate.core.manual_recovery import (
    ManualRecoveryError,
    ManualRecoveryOutcome,
    RECOVERABLE_STATES,
)

from vaultrotate.core.manual_recovery_controller import (
    ManualRecoveryController,
)

from vaultrotate.security.claim_review_token import (
    REVIEW_TTL_NS,
)


def recover(
    controller,
    task,
    review,
    outcome=ManualRecoveryOutcome.ORIGINAL_CONFIRMED,
    master=MASTER,
):

    request = make_request(
        task,
        outcome=outcome,
    )

    return controller.reconcile(
        request,
        master_password=SecretStr(master),
        review=review,
    )


@pytest.mark.parametrize(
    "state",
    list(RECOVERABLE_STATES),
)
def test_review_creation_is_read_only(
    environment,
    controller,
    state,
):

    credential, task = interrupted_rotation(
        environment,
        state,
    )

    before = snapshot(environment)

    review = controller.review(
        task.id
    )

    assert review.task_id == task.id

    assert review.account_id == credential.id

    assert review.state == state

    assert len(review.authentication_tag) == 64

    assert len(review.credential_fingerprint) == 64

    assert len(review.recovery_fingerprint) == 64

    assert len(review.database_fingerprint) == 64

    assert (
        review.expires_at_ns - review.issued_at_ns
        == REVIEW_TTL_NS
    )

    assert snapshot(environment) == before


def test_authenticated_recovery_succeeds(
    environment,
    controller,
):

    credential, task = interrupted_rotation(
        environment
    )

    review = controller.review(task.id)

    result = recover(
        controller,
        task,
        review,
        ManualRecoveryOutcome.REPLACEMENT_CONFIRMED,
    )

    assert result.recovery_resolved

    assert result.user_confirmed

    assert not result.automatically_verified

    assert result.state == (
        RotationState.MANUALLY_RECONCILED
    )

    assert (
        environment["store"]
        .get(credential.id)
        .password.get_secret_value()
        == REPLACEMENT
    )


def test_review_argument_is_mandatory(
    environment,
    controller,
):

    _, task = interrupted_rotation(
        environment
    )

    request = make_request(task)

    before = snapshot(environment)

    with pytest.raises(TypeError):

        controller.reconcile(
            request,
            master_password=SecretStr(MASTER),
        )

    assert snapshot(environment) == before


def test_null_review_rejected(
    environment,
    controller,
):

    _, task = interrupted_rotation(
        environment
    )

    before = snapshot(environment)

    with pytest.raises(
        ManualRecoveryError,
        match="Authenticated recovery review required",
    ):

        recover(
            controller,
            task,
            None,
        )

    assert snapshot(environment) == before


@pytest.mark.parametrize(
    "field,value",
    [
        ("task_id", "different-task"),
        ("account_id", "different-account"),
        ("state", RotationState.COMPLETED),
        ("credential_fingerprint", "0" * 64),
        ("recovery_fingerprint", "0" * 64),
        ("database_fingerprint", "0" * 64),
        ("session_epoch", -1),
        ("issued_at_ns", 0),
        ("expires_at_ns", 0),
        ("authentication_tag", ""),
        ("authentication_tag", "0" * 64),
        ("authentication_tag", None),
    ],
)
def test_modified_review_rejected(
    environment,
    controller,
    field,
    value,
):

    _, task = interrupted_rotation(
        environment
    )

    review = controller.review(task.id)

    modified = replace(
        review,
        **{field: value},
    )

    before = snapshot(environment)

    with pytest.raises(ManualRecoveryError):

        recover(
            controller,
            task,
            modified,
        )

    assert snapshot(environment) == before


def test_expired_review_rejected(
    environment,
    controller,
):

    _, task = interrupted_rotation(
        environment
    )

    review = controller.review(task.id)

    before = snapshot(environment)

    with patch(
        CLOCK,
        return_value=review.expires_at_ns,
    ):

        with pytest.raises(
            ManualRecoveryError,
            match="expired",
        ):

            recover(
                controller,
                task,
                review,
            )

    assert snapshot(environment) == before


def test_review_expires_during_validation(
    environment,
    controller,
):

    _, task = interrupted_rotation(
        environment
    )

    review = controller.review(task.id)

    before = snapshot(environment)

    with patch(
        CLOCK,
        side_effect=[
            review.issued_at_ns,
            review.expires_at_ns,
        ],
    ):

        with pytest.raises(
            ManualRecoveryError,
            match="expired",
        ):

            recover(
                controller,
                task,
                review,
            )

    assert snapshot(environment) == before


def test_cross_controller_review_rejected(
    environment,
    controller,
):

    _, task = interrupted_rotation(
        environment
    )

    review = controller.review(task.id)

    other = ManualRecoveryController(
        environment["journal"],
        environment["queue"]._repository,
        environment["versions"],
    )

    before = snapshot(environment)

    with pytest.raises(
        ManualRecoveryError,
        match="authentication failed",
    ):

        recover(
            other,
            task,
            review,
        )

    assert snapshot(environment) == before


def test_session_change_invalidates_review(
    environment,
    controller,
):

    _, task = interrupted_rotation(
        environment
    )

    review = controller.review(task.id)

    vault = environment["vault"]

    vault.lock()

    assert vault.unlock(MASTER)

    before = snapshot(environment)

    with pytest.raises(
        ManualRecoveryError,
        match="session has changed",
    ):

        recover(
            controller,
            task,
            review,
        )

    assert snapshot(environment) == before


def test_changed_task_metadata_invalidates_review(
    environment,
    controller,
):

    _, task = interrupted_rotation(
        environment
    )

    review = controller.review(task.id)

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

    with pytest.raises(
        ManualRecoveryError,
        match="records have changed",
    ):

        recover(
            controller,
            task,
            review,
        )

    assert snapshot(environment) == before


def test_changed_recovery_invalidates_review(
    environment,
    controller,
):

    _, task = interrupted_rotation(
        environment
    )

    review = controller.review(task.id)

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

        recover(
            controller,
            task,
            review,
        )

    assert snapshot(environment) == before


def test_wrong_master_password_preserves_records(
    environment,
    controller,
):

    _, task = interrupted_rotation(
        environment
    )

    review = controller.review(task.id)

    before = snapshot(environment)

    with pytest.raises(
        ManualRecoveryError,
        match="authentication failed",
    ):

        recover(
            controller,
            task,
            review,
            master="Wrong-Dummy-Master-Password",
        )

    assert snapshot(environment) == before


def test_review_cannot_be_reused_after_success(
    environment,
    controller,
):

    _, task = interrupted_rotation(
        environment
    )

    review = controller.review(task.id)

    recover(
        controller,
        task,
        review,
    )

    before = snapshot(environment)

    with pytest.raises(ManualRecoveryError):

        recover(
            controller,
            task,
            review,
        )

    assert snapshot(environment) == before


def test_review_contains_no_passwords(
    environment,
    controller,
):

    _, task = interrupted_rotation(
        environment
    )

    review = controller.review(task.id)

    for secret in (
        MASTER,
        PASSWORD,
        REPLACEMENT,
    ):

        assert secret not in repr(review)


def test_unknown_task_review_rejected(
    environment,
    controller,
):

    before = snapshot(environment)

    with pytest.raises(
        ManualRecoveryError,
        match="task not found",
    ):

        controller.review(
            "nonexistent-task"
        )

    assert snapshot(environment) == before
