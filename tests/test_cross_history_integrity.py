from dataclasses import replace
from datetime import timedelta
from unittest.mock import patch

import pytest

from test_batch_rotation import environment

from test_manual_recovery_history import (
    historical_record,
    persist_history,
)

from test_claim_resolution_history import (
    make_record,
)

from test_claim_history_integrity import (
    insert_raw_history,
    inspect_history,
)

from test_stale_claim_resolution import (
    controller,
    resolve,
)

from test_stale_claim_inspection import (
    pending_claim,
)

from test_manual_recovery_controller import (
    snapshot,
)

from test_authenticated_claim_reviews import CLOCK

from vaultrotate.core.rotation import RotationState

from vaultrotate.core.stale_claim_resolution import (
    StaleClaimResolutionError,
)

from vaultrotate.storage.claim_resolution_history import (
    ClaimResolutionOutcome,
)

from vaultrotate.storage.backup_rotation_integrity import (
    verify_rotation_integrity,
    BackupRotationIntegrityError,
)

from vaultrotate.storage.recovery_reconciliation import (
    RecoveryIssueType,
)


def linked_claim_record(manual_record, **overrides):

    values = {
        "task_id": manual_record.task_id,
        "account_id": manual_record.account_id,
        "outcome": ClaimResolutionOutcome.PASSWORD_RECONCILED,
        "resulting_state": RotationState.MANUALLY_RECONCILED,
        "resolved_at": (
            manual_record.reconciled_at
            + timedelta(seconds=1)
        ),
    }

    values.update(overrides)

    return make_record(**values)


@pytest.fixture
def linked_histories(
    environment,
    historical_record,
):

    credential, task, manual_record = historical_record

    persist_history(
        environment,
        manual_record,
    )

    claim_record = linked_claim_record(
        manual_record
    )

    insert_raw_history(
        environment,
        claim_record,
    )

    return credential, task, manual_record, claim_record


def test_matching_histories_are_valid(
    environment,
    linked_histories,
):

    report = inspect_history(environment)

    assert report.valid

    assert report.total_records == 1


def test_manual_history_without_claim_is_valid(
    environment,
    historical_record,
):

    _, _, manual_record = historical_record

    persist_history(
        environment,
        manual_record,
    )

    assert inspect_history(environment).valid


def test_missing_manual_history_rejected(
    environment,
    historical_record,
):

    _, _, manual_record = historical_record

    claim_record = linked_claim_record(
        manual_record
    )

    insert_raw_history(
        environment,
        claim_record,
    )

    report = inspect_history(environment)

    assert not report.valid

    assert any(
        "exactly one manual recovery history"
        in issue.message
        for issue in report.issues
    )


def test_missing_history_table_rejected(
    environment,
    linked_histories,
):

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            "DROP TABLE manual_recovery_history"
        )

    before = snapshot(environment)

    report = inspect_history(environment)

    assert not report.valid

    assert any(
        "manual recovery history is missing"
        in issue.message
        for issue in report.issues
    )

    assert snapshot(environment) == before


def test_corrupted_manual_history_rejected(
    environment,
    linked_histories,
):

    _, task, _, _ = linked_histories

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            """
            UPDATE manual_recovery_history
            SET encrypted_data = ?
            WHERE task_id = ?
            """,
            (b"invalid", task.id),
        )

    before = snapshot(environment)

    report = inspect_history(environment)

    assert not report.valid

    assert any(
        "Linked manual recovery history authentication failed"
        in issue.message
        for issue in report.issues
    )

    assert snapshot(environment) == before


def test_cross_history_account_mismatch(
    environment,
    historical_record,
):

    _, _, manual_record = historical_record

    persist_history(
        environment,
        manual_record,
    )

    claim_record = linked_claim_record(
        manual_record,
        account_id="different-account",
    )

    insert_raw_history(
        environment,
        claim_record,
    )

    report = inspect_history(environment)

    assert not report.valid

    assert any(
        "Claim and manual recovery history identity mismatch"
        in issue.message
        for issue in report.issues
    )


def test_claim_cannot_predate_manual_reconciliation(
    environment,
    historical_record,
):

    _, _, manual_record = historical_record

    persist_history(
        environment,
        manual_record,
    )

    claim_record = linked_claim_record(
        manual_record,
        resolved_at=(
            manual_record.reconciled_at
            - timedelta(seconds=1)
        ),
    )

    insert_raw_history(
        environment,
        claim_record,
    )

    report = inspect_history(environment)

    assert not report.valid

    assert any(
        "Claim resolution precedes manual password reconciliation"
        in issue.message
        for issue in report.issues
    )


def test_equal_history_timestamps_allowed(
    environment,
    historical_record,
):

    _, _, manual_record = historical_record

    persist_history(
        environment,
        manual_record,
    )

    claim_record = linked_claim_record(
        manual_record,
        resolved_at=manual_record.reconciled_at,
    )

    insert_raw_history(
        environment,
        claim_record,
    )

    assert inspect_history(environment).valid


def test_duplicate_password_reconciliation_claims(
    environment,
    linked_histories,
):

    _, _, _, original = linked_histories

    duplicate = replace(
        original,
        execution_id="e" * 64,
        claim_fingerprint="f" * 64,
    )

    insert_raw_history(
        environment,
        duplicate,
    )

    report = inspect_history(environment)

    assert not report.valid

    assert any(
        "Multiple password reconciliation claims"
        in issue.message
        for issue in report.issues
    )


def test_backup_accepts_matching_histories(
    environment,
    linked_histories,
):

    journal = environment["journal"]

    with journal._connection() as connection:

        connection.execute("BEGIN")

        report = verify_rotation_integrity(
            connection,
            journal._require_key(),
        )

    assert not report.requires_attention


def test_backup_rejects_duplicate_password_claims(
    environment,
    linked_histories,
):

    _, _, _, original = linked_histories

    insert_raw_history(
        environment,
        replace(
            original,
            execution_id="e" * 64,
            claim_fingerprint="f" * 64,
        ),
    )

    journal = environment["journal"]

    with journal._connection() as connection:

        connection.execute("BEGIN")

        with pytest.raises(
            BackupRotationIntegrityError,
            match="Multiple password reconciliation claims",
        ):

            verify_rotation_integrity(
                connection,
                journal._require_key(),
            )


def test_reconciler_reports_cross_history_inconsistency(
    environment,
    linked_histories,
):

    _, _, _, original = linked_histories

    insert_raw_history(
        environment,
        replace(
            original,
            execution_id="e" * 64,
            claim_fingerprint="f" * 64,
        ),
    )

    report = environment["reconciler"].inspect()

    assert report.requires_attention

    assert any(
        issue.issue_type
        == RecoveryIssueType.CLAIM_HISTORY_INCONSISTENCY
        for issue in report.issues
    )


def test_history_survives_credential_deletion(
    environment,
    linked_histories,
):

    credential, _, _, _ = linked_histories

    environment["store"].delete(
        credential.id
    )

    assert inspect_history(environment).valid


def test_review_expiration_before_claim_deletion(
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


def test_cross_history_failure_rolls_back_resolution(
    environment,
    controller,
):

    from test_stale_claim_inspection import recovery_claim

    from test_stale_claim_resolution import make_request

    from vaultrotate.core.manual_recovery import (
        ManualRecoveryOutcome,
    )

    _, task = recovery_claim(environment)

    review = controller.review()

    before = snapshot(environment)

    request = make_request(
        task,
        ManualRecoveryOutcome.REPLACEMENT_CONFIRMED,
    )

    with patch(
        "vaultrotate.core.stale_claim_resolution."
        "verify_rotation_integrity",
        side_effect=BackupRotationIntegrityError(
            "Simulated cross-history validation failure."
        ),
    ):

        with pytest.raises(StaleClaimResolutionError):

            resolve(
                controller,
                review,
                request=request,
            )

    assert snapshot(environment) == before

    assert environment["journal"].count() == 1
