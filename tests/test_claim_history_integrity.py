from dataclasses import replace
from datetime import datetime, timezone

import pytest

from test_batch_rotation import environment

from test_manual_rotation_management import (
    legacy_rotation,
)

from test_lifecycle_account_policy import (
    set_legacy_state,
)

from test_claim_resolution_history import (
    EXECUTION_ID,
    make_record,
    persist,
)

from vaultrotate.core.rotation import (
    RotationState,
    TERMINAL_STATES,
)

from vaultrotate.storage.claim_resolution_history import (
    ClaimResolutionHistoryError,
    ClaimResolutionOutcome,
    encrypt_resolution,
)

from vaultrotate.storage.claim_history_integrity import (
    inspect_claim_history_integrity,
    require_claim_not_resolved,
    is_reachable_state,
)

from vaultrotate.storage.execution_claim import (
    ExecutionClaim,
    ExecutionClaimStore,
    ExecutionClaimError,
    encrypt_claim,
)

from vaultrotate.storage.rotation_lock import (
    rotation_execution_lock,
)

from vaultrotate.storage.backup_rotation_integrity import (
    verify_rotation_integrity,
    BackupRotationIntegrityError,
)

from vaultrotate.storage.recovery_reconciliation import (
    RecoveryIssueType,
)


@pytest.mark.parametrize(
    "state",
    list(RotationState),
)
def test_state_reachable_from_itself(state):

    assert is_reachable_state(
        state,
        state,
    )


@pytest.mark.parametrize(
    "previous",
    list(TERMINAL_STATES),
)
@pytest.mark.parametrize(
    "current",
    list(RotationState),
)
def test_terminal_states_cannot_progress(
    previous,
    current,
):

    assert is_reachable_state(
        previous,
        current,
    ) == (previous == current)


@pytest.mark.parametrize(
    "current",
    list(RotationState),
)
def test_deferred_rotation_can_progress(current):

    assert is_reachable_state(
        RotationState.DEFERRED,
        current,
    )


@pytest.mark.parametrize(
    "previous,current",
    [
        (None, RotationState.PENDING),
        (RotationState.PENDING, None),
        ("Pending rotation", RotationState.PENDING),
        (RotationState.PENDING, "Cancelled"),
    ],
)
def test_invalid_state_inputs(
    previous,
    current,
):

    assert not is_reachable_state(
        previous,
        current,
    )


@pytest.fixture
def resolved_record(environment):

    credential, task = legacy_rotation(
        environment
    )

    set_legacy_state(
        environment,
        task.id,
        RotationState.CANCELLED,
    )

    task = environment["queue"].get(
        task.id
    )

    record = make_record(
        task_id=task.id,
        account_id=credential.id,
        resolved_at=max(
            datetime.now(timezone.utc),
            task.updated_at,
        ),
    )

    persist(
        environment,
        record,
    )

    return record


def inspect_history(environment):

    tasks = {
        task.id: task
        for task in environment["queue"].list_tasks()
    }

    journal = environment["journal"]

    with journal._connection() as connection:

        connection.execute("BEGIN")

        return inspect_claim_history_integrity(
            connection,
            journal._require_key(),
            tasks,
        )


def replay_check(
    environment,
    execution_id,
):

    journal = environment["journal"]

    with journal._connection() as connection:

        connection.execute("BEGIN")

        require_claim_not_resolved(
            connection,
            journal._require_key(),
            execution_id,
        )


def insert_raw_history(
    environment,
    record,
):

    journal = environment["journal"]

    with journal._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        data = encrypt_resolution(
            journal._require_key(),
            record,
        )

        connection.execute(
            """
            INSERT INTO claim_resolution_history (
                execution_id,
                task_id,
                account_id,
                encrypted_data
            )
            VALUES (?, ?, ?, ?)
            """,
            (
                record.execution_id,
                record.task_id,
                record.account_id,
                data,
            ),
        )


def replay_claim(
    environment,
    record,
):

    journal = environment["journal"]

    claims = ExecutionClaimStore(
        journal,
        environment["queue"]._repository,
        environment["versions"],
    )

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ) as lease:

        claims.initialize(lease)

        claim = ExecutionClaim(
            execution_id=record.execution_id,
            task_id=record.task_id,
            account_id=record.account_id,
            created_at=record.resolved_at,
        )

        with journal._connection() as connection:

            connection.execute("BEGIN IMMEDIATE")

            data = encrypt_claim(
                journal._require_key(),
                claim,
            )

            connection.execute(
                """
                INSERT INTO execution_claims (
                    id,
                    encrypted_data
                )
                VALUES (1, ?)
                """,
                (data,),
            )

    return claims


def test_empty_history_valid(environment):

    report = inspect_history(environment)

    assert report.valid

    assert report.total_records == 0


def test_valid_history(
    environment,
    resolved_record,
):

    report = inspect_history(environment)

    assert report.valid

    assert report.total_records == 1


def test_resolved_execution_rejected(
    environment,
    resolved_record,
):

    with pytest.raises(
        ClaimResolutionHistoryError,
        match="already been resolved",
    ):

        replay_check(
            environment,
            resolved_record.execution_id,
        )


def test_new_execution_identifier_allowed(
    environment,
    resolved_record,
):

    replay_check(
        environment,
        "f" * 64,
    )


def test_corrupted_history_detected(
    environment,
    resolved_record,
):

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            """
            UPDATE claim_resolution_history
            SET encrypted_data = ?
            """,
            (b"invalid",),
        )

    assert not inspect_history(environment).valid


def test_corrupted_history_blocks_replay_check(
    environment,
    resolved_record,
):

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            """
            UPDATE claim_resolution_history
            SET encrypted_data = ?
            """,
            (b"invalid",),
        )

    with pytest.raises(
        ClaimResolutionHistoryError
    ):

        replay_check(
            environment,
            "f" * 64,
        )


def test_orphaned_history_detected(
    environment,
    resolved_record,
):

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            """
            DELETE FROM rotation_tasks
            WHERE id = ?
            """,
            (resolved_record.task_id,),
        )

    report = inspect_history(environment)

    assert not report.valid

    assert any(
        "Orphaned" in issue.message
        for issue in report.issues
    )


def test_impossible_history_transition_detected(
    environment,
    resolved_record,
):

    set_legacy_state(
        environment,
        resolved_record.task_id,
        RotationState.PENDING,
    )

    report = inspect_history(environment)

    assert not report.valid

    assert any(
        "lifecycle mismatch" in issue.message
        for issue in report.issues
    )


def test_duplicate_claim_fingerprint_detected(
    environment,
    resolved_record,
):

    duplicate = replace(
        resolved_record,
        execution_id="e" * 64,
    )

    insert_raw_history(
        environment,
        duplicate,
    )

    report = inspect_history(environment)

    assert not report.valid

    assert any(
        "Duplicate resolved claim fingerprint"
        in issue.message
        for issue in report.issues
    )


def test_claim_account_mismatch_detected(
    environment,
    resolved_record,
):

    modified = replace(
        resolved_record,
        execution_id="e" * 64,
        claim_fingerprint="d" * 64,
        account_id="other-account",
    )

    insert_raw_history(
        environment,
        modified,
    )

    report = inspect_history(environment)

    assert not report.valid

    assert any(
        "identity mismatch" in issue.message
        for issue in report.issues
    )


def test_replayed_claim_detected(
    environment,
    resolved_record,
):

    replay_claim(
        environment,
        resolved_record,
    )

    report = inspect_history(environment)

    assert not report.valid

    assert any(
        "replayed" in issue.message
        for issue in report.issues
    )


def test_claim_store_rejects_replayed_claim(
    environment,
    resolved_record,
):

    claims = replay_claim(
        environment,
        resolved_record,
    )

    with pytest.raises(
        ExecutionClaimError,
        match="history validation failed",
    ):

        claims.inspect()


def test_replay_remains_preserved(
    environment,
    resolved_record,
):

    claims = replay_claim(
        environment,
        resolved_record,
    )

    with pytest.raises(ExecutionClaimError):

        claims.inspect()

    with environment["journal"]._connection() as connection:

        count = connection.execute(
            "SELECT COUNT(*) FROM execution_claims"
        ).fetchone()[0]

    assert count == 1


def test_backup_accepts_valid_claim_history(
    environment,
    resolved_record,
):

    journal = environment["journal"]

    with journal._connection() as connection:

        connection.execute("BEGIN")

        report = verify_rotation_integrity(
            connection,
            journal._require_key(),
        )

    assert not report.requires_attention


def test_backup_rejects_replayed_claim(
    environment,
    resolved_record,
):

    replay_claim(
        environment,
        resolved_record,
    )

    journal = environment["journal"]

    with journal._connection() as connection:

        connection.execute("BEGIN")

        with pytest.raises(
            BackupRotationIntegrityError,
            match="replayed",
        ):

            verify_rotation_integrity(
                connection,
                journal._require_key(),
            )


def test_reconciler_reports_replayed_claim(
    environment,
    resolved_record,
):

    replay_claim(
        environment,
        resolved_record,
    )

    report = environment["reconciler"].inspect()

    assert report.requires_attention

    assert any(
        issue.issue_type
        == RecoveryIssueType.CLAIM_HISTORY_INCONSISTENCY
        for issue in report.issues
    )


def test_integrity_requires_transaction(
    environment,
):

    journal = environment["journal"]

    with journal._connection() as connection:

        with pytest.raises(
            ClaimResolutionHistoryError,
            match="active transaction",
        ):

            inspect_claim_history_integrity(
                connection,
                journal._require_key(),
                {},
            )


def test_replay_check_requires_transaction(
    environment,
):

    journal = environment["journal"]

    with journal._connection() as connection:

        with pytest.raises(
            ClaimResolutionHistoryError,
            match="active transaction",
        ):

            require_claim_not_resolved(
                connection,
                journal._require_key(),
                EXECUTION_ID,
            )


def test_legacy_database_without_history_table():

    import sqlite3

    connection = sqlite3.connect(":memory:")

    try:

        connection.execute("BEGIN")

        report = inspect_claim_history_integrity(
            connection,
            b"x" * 32,
            {},
        )

        assert report.valid

        require_claim_not_resolved(
            connection,
            b"x" * 32,
            EXECUTION_ID,
        )

    finally:

        connection.close()
