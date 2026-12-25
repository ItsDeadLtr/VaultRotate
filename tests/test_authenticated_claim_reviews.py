from dataclasses import replace
from unittest.mock import patch

import pytest

from pydantic import SecretStr

from test_batch_rotation import (
    environment,
    MASTER,
)

from test_stale_claim_resolution import (
    controller,
    resolve,
    claim_for,
    claim_history_for,
)

from test_stale_claim_inspection import (
    pending_claim,
    recovery_claim,
)

from test_manual_recovery_controller import (
    snapshot,
)

from test_lifecycle_account_policy import (
    create_legacy_intervention,
)

from vaultrotate.core.rotation import RotationState

from vaultrotate.core.authentication_challenge import (
    ChallengeType,
)

from vaultrotate.core.stale_claim_resolution import (
    StaleClaimResolutionController,
    StaleClaimResolutionError,
)

from vaultrotate.security.claim_review_token import (
    ClaimReviewAuthenticator,
    ClaimReviewTokenError,
    REVIEW_TTL_NS,
)

from vaultrotate.storage.stale_claim_inspection import (
    StaleClaimClassification,
)

from vaultrotate.storage.claim_resolution_history import (
    ClaimResolutionOutcome,
)

from vaultrotate.storage.manual_recovery_authorization import (
    require_transaction_reauthentication,
)

from vaultrotate.storage.execution_transaction import (
    execution_transaction,
)

from vaultrotate.storage.rotation_lock import (
    rotation_execution_lock,
)

from vaultrotate.core.manual_recovery import (
    ManualRecoveryError,
)


CLOCK = (
    "vaultrotate.security.claim_review_token."
    "time.monotonic_ns"
)


def test_review_contains_authenticated_metadata(
    environment,
    controller,
):

    pending_claim(environment)

    review = controller.review()

    assert len(review.authentication_tag) == 64

    assert review.issued_at_ns > 0

    assert (
        review.expires_at_ns - review.issued_at_ns
        == REVIEW_TTL_NS
    )

    assert controller._review_authenticator.verify(
        review
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("database_fingerprint", "0" * 64),
        ("session_epoch", -1),
        ("issued_at_ns", 0),
        ("expires_at_ns", 0),
        ("authentication_tag", ""),
        ("authentication_tag", "0" * 64),
        ("authentication_tag", "invalid"),
        ("authentication_tag", None),
    ],
)
def test_modified_review_rejected(
    environment,
    controller,
    field,
    value,
):

    pending_claim(environment)

    review = controller.review()

    modified = replace(
        review,
        **{field: value},
    )

    before = snapshot(environment)

    with pytest.raises(
        StaleClaimResolutionError
    ):

        resolve(
            controller,
            modified,
        )

    assert snapshot(environment) == before


@pytest.mark.parametrize(
    "field,value",
    [
        ("task_id", "different-task"),
        ("account_id", "different-account"),
        ("claim_fingerprint", "0" * 64),
        ("credential_fingerprint", "0" * 64),
        ("recovery_fingerprint", "0" * 64),
        ("state", RotationState.COMPLETED),
        ("message", "Modified"),
        (
            "classification",
            StaleClaimClassification.COMPLETED_REVIEW,
        ),
    ],
)
def test_modified_nested_report_rejected(
    environment,
    controller,
    field,
    value,
):

    pending_claim(environment)

    review = controller.review()

    modified = replace(
        review,
        report=replace(
            review.report,
            **{field: value},
        ),
    )

    before = snapshot(environment)

    with pytest.raises(
        StaleClaimResolutionError
    ):

        resolve(
            controller,
            modified,
        )

    assert snapshot(environment) == before


def test_review_cannot_move_between_controllers(
    environment,
    controller,
):

    pending_claim(environment)

    review = controller.review()

    other = StaleClaimResolutionController(
        environment["journal"],
        environment["queue"]._repository,
        environment["versions"],
    )

    before = snapshot(environment)

    with pytest.raises(
        StaleClaimResolutionError,
        match="authentication failed",
    ):

        resolve(
            other,
            review,
        )

    assert snapshot(environment) == before


def test_independent_authenticator_rejects_review(
    environment,
    controller,
):

    pending_claim(environment)

    review = controller.review()

    other = ClaimReviewAuthenticator()

    with pytest.raises(
        ClaimReviewTokenError
    ):

        other.verify(review)


@pytest.mark.parametrize(
    "offset",
    [0, 1, 60_000_000_000, REVIEW_TTL_NS - 1],
)
def test_review_valid_before_expiration(
    environment,
    controller,
    offset,
):

    pending_claim(environment)

    review = controller.review()

    with patch(
        CLOCK,
        return_value=(
            review.issued_at_ns + offset
        ),
    ):

        assert controller._review_authenticator.verify(
            review
        )


@pytest.mark.parametrize(
    "offset",
    [0, 1, 60_000_000_000],
)
def test_expired_review_rejected(
    environment,
    controller,
    offset,
):

    pending_claim(environment)

    review = controller.review()

    before = snapshot(environment)

    with patch(
        CLOCK,
        return_value=(
            review.expires_at_ns + offset
        ),
    ):

        with pytest.raises(
            StaleClaimResolutionError,
            match="expired",
        ):

            resolve(
                controller,
                review,
            )

    assert snapshot(environment) == before


def test_review_expires_during_authentication(
    environment,
    controller,
):

    pending_claim(environment)

    review = controller.review()

    before = snapshot(environment)

    with patch(
        CLOCK,
        side_effect=[
            review.issued_at_ns,
            review.expires_at_ns,
        ],
    ):

        with pytest.raises(
            StaleClaimResolutionError,
            match="expired",
        ):

            resolve(
                controller,
                review,
            )

    assert snapshot(environment) == before


def test_review_rejects_invalid_clock(
    environment,
    controller,
):

    pending_claim(environment)

    review = controller.review()

    with patch(
        CLOCK,
        return_value=(
            review.issued_at_ns - 1
        ),
    ):

        with pytest.raises(
            ClaimReviewTokenError
        ):

            controller._review_authenticator.verify(
                review
            )


def test_authenticated_review_cannot_be_reissued(
    environment,
    controller,
):

    pending_claim(environment)

    review = controller.review()

    with pytest.raises(
        ClaimReviewTokenError,
        match="already been authenticated",
    ):

        controller._review_authenticator.issue(
            review
        )


def test_fresh_review_can_replace_expired_review(
    environment,
    controller,
):

    pending_claim(environment)

    old = controller.review()

    with patch(
        CLOCK,
        return_value=old.expires_at_ns,
    ):

        fresh = controller.review()

        assert (
            fresh.authentication_tag
            != old.authentication_tag
        )

        result = resolve(
            controller,
            fresh,
        )

    assert result.claim_resolved


def test_generic_reauthentication_success(
    environment,
):

    journal = environment["journal"]

    before = snapshot(environment)

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ) as lease:

        with execution_transaction(
            journal,
            lease,
        ) as connection:

            require_transaction_reauthentication(
                journal,
                connection,
                lease,
                SecretStr(MASTER),
            )

    assert snapshot(environment) == before


@pytest.mark.parametrize(
    "password",
    [
        None,
        MASTER,
        SecretStr(""),
        SecretStr("Wrong-Dummy-Master-Password"),
    ],
)
def test_generic_reauthentication_rejects_invalid_password(
    environment,
    password,
):

    journal = environment["journal"]

    before = snapshot(environment)

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ) as lease:

        with execution_transaction(
            journal,
            lease,
        ) as connection:

            with pytest.raises(
                ManualRecoveryError
            ):

                require_transaction_reauthentication(
                    journal,
                    connection,
                    lease,
                    password,
                )

    assert snapshot(environment) == before


def test_non_password_resolution_uses_generic_authentication(
    environment,
    controller,
):

    pending_claim(environment)

    review = controller.review()

    with patch(
        "vaultrotate.core.stale_claim_resolution."
        "require_manual_recovery_authorization",
        side_effect=AssertionError(
            "Synthetic recovery authorization used."
        ),
    ):

        result = resolve(
            controller,
            review,
        )

    assert result.claim_resolved

    assert result.password_recovery is None


def intervention_snapshot(environment):

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN")

        return tuple(
            connection.execute(
                """
                SELECT id, task_id, account_id,
                       encrypted_data
                FROM authentication_interventions
                ORDER BY id
                """
            ).fetchall()
        )


@pytest.mark.parametrize(
    "challenge",
    [
        ChallengeType.TOTP,
        ChallengeType.SMS,
        ChallengeType.EMAIL,
        ChallengeType.CAPTCHA,
    ],
)
def test_deferred_claim_resolution_preserves_intervention(
    environment,
    controller,
    challenge,
):

    credential, task = pending_claim(
        environment
    )

    create_legacy_intervention(
        environment,
        task,
        challenge,
    )

    original_task = environment["queue"].get(
        task.id
    )

    original_credential = environment[
        "store"
    ].get(credential.id)

    original_interventions = intervention_snapshot(
        environment
    )

    claim = claim_for(environment)

    review = controller.review()

    assert review.report.classification == (
        StaleClaimClassification.DEFERRED_REVIEW
    )

    result = resolve(
        controller,
        review,
    )

    assert result.claim_resolved

    assert result.state == RotationState.DEFERRED

    assert result.outcome == (
        ClaimResolutionOutcome.DEFERRED_PRESERVED
    )

    assert result.password_recovery is None

    assert not result.automatically_verified

    assert claim_for(environment) is None

    assert environment["queue"].get(
        task.id
    ) == original_task

    assert environment["store"].get(
        credential.id
    ) == original_credential

    assert intervention_snapshot(
        environment
    ) == original_interventions

    assert claim_history_for(
        environment,
        claim.execution_id,
    ).outcome == (
        ClaimResolutionOutcome.DEFERRED_PRESERVED
    )


def test_changed_intervention_invalidates_review(
    environment,
    controller,
):

    _, task = pending_claim(environment)

    intervention = create_legacy_intervention(
        environment,
        task,
        ChallengeType.TOTP,
    )

    review = controller.review()

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            """
            UPDATE authentication_interventions
            SET encrypted_data = ?
            WHERE id = ?
            """,
            (
                b"invalid",
                intervention.id,
            ),
        )

    before = snapshot(environment)

    with pytest.raises(
        StaleClaimResolutionError
    ):

        resolve(
            controller,
            review,
        )

    assert snapshot(environment) == before


def test_deferred_resolution_failure_preserves_everything(
    environment,
    controller,
):

    _, task = pending_claim(environment)

    create_legacy_intervention(
        environment,
        task,
        ChallengeType.CAPTCHA,
    )

    review = controller.review()

    before = snapshot(environment)

    with patch(
        "vaultrotate.core.stale_claim_resolution."
        "insert_resolution",
        side_effect=RuntimeError(
            "Simulated claim history failure."
        ),
    ):

        with pytest.raises(
            StaleClaimResolutionError
        ):

            resolve(
                controller,
                review,
            )

    assert snapshot(environment) == before

    assert claim_for(environment) is not None
