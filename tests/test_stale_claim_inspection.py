from dataclasses import FrozenInstanceError

import pytest

from test_batch_rotation import environment

from test_manual_rotation_management import (
    legacy_rotation,
    insert_claim,
)

from test_manual_recovery_controller import (
    interrupted_rotation,
    snapshot,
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
    RECOVERABLE_STATES,
)

from vaultrotate.storage.rotation_lock import (
    rotation_execution_lock,
)

from vaultrotate.storage.stale_claim_inspection import (
    StaleClaimInspector,
    StaleClaimInspectionError,
    StaleClaimClassification,
    StaleClaimReport,
)


@pytest.fixture
def inspector(environment):

    return StaleClaimInspector(
        environment["journal"],
        environment["queue"]._repository,
        environment["versions"],
    )


def pending_claim(environment):

    credential, task = legacy_rotation(
        environment
    )

    environment["versions"].bind(
        task.id
    )

    insert_claim(
        environment,
        task,
    )

    return credential, task


def recovery_claim(
    environment,
    state=RotationState.RECOVERY_REQUIRED,
):

    credential, task = interrupted_rotation(
        environment,
        state,
    )

    insert_claim(
        environment,
        task,
    )

    return credential, task


def test_no_claim(environment, inspector):

    before = snapshot(environment)

    report = inspector.inspect()

    assert report.classification == (
        StaleClaimClassification.NO_CLAIM
    )

    assert not report.requires_attention

    assert not report.can_remove_claim

    assert snapshot(environment) == before


def test_pending_claim_classification(
    environment,
    inspector,
):

    credential, task = pending_claim(
        environment
    )

    before = snapshot(environment)

    report = inspector.inspect()

    assert report.classification == (
        StaleClaimClassification.PENDING_CANCELLATION
    )

    assert report.task_id == task.id

    assert report.account_id == credential.id

    assert report.state == RotationState.PENDING

    assert report.requires_attention

    assert not report.can_remove_claim

    assert report.recovery_fingerprint is None

    assert len(report.claim_fingerprint) == 64

    assert len(report.credential_fingerprint) == 64

    assert snapshot(environment) == before


@pytest.mark.parametrize(
    "state",
    list(RECOVERABLE_STATES),
)
def test_recovery_claim_classification(
    environment,
    inspector,
    state,
):

    credential, task = recovery_claim(
        environment,
        state,
    )

    before = snapshot(environment)

    report = inspector.inspect()

    assert report.classification == (
        StaleClaimClassification.PASSWORD_RECOVERY
    )

    assert report.task_id == task.id

    assert report.account_id == credential.id

    assert report.state == state

    assert len(report.claim_fingerprint) == 64

    assert len(report.credential_fingerprint) == 64

    assert len(report.recovery_fingerprint) == 64

    assert not report.can_remove_claim

    assert snapshot(environment) == before


def test_claim_fingerprints_are_stable(
    environment,
    inspector,
):

    recovery_claim(environment)

    first = inspector.inspect()

    second = inspector.inspect()

    assert not first.is_blocked

    assert first == second


def test_report_is_immutable():

    report = StaleClaimReport(
        classification=(
            StaleClaimClassification.NO_CLAIM
        )
    )

    with pytest.raises(FrozenInstanceError):

        report.message = "Modified"


@pytest.mark.parametrize(
    "classification",
    list(StaleClaimClassification),
)
def test_inspection_never_grants_removal(
    classification,
):

    report = StaleClaimReport(
        classification=classification
    )

    assert not report.can_remove_claim


def test_corrupted_claim_blocks_inspection(
    environment,
    inspector,
):

    _, task = interrupted_rotation(
        environment
    )

    insert_claim(
        environment,
        task,
        corrupted=True,
    )

    before = snapshot(environment)

    report = inspector.inspect()

    assert report.is_blocked

    assert report.requires_attention

    assert not report.can_remove_claim

    assert snapshot(environment) == before


@pytest.mark.parametrize(
    "table,column,value",
    [
        (
            "credentials",
            "encrypted_data",
            b"invalid",
        ),
        (
            "recovery_journal",
            "encrypted_data",
            b"invalid",
        ),
        (
            "rotation_versions",
            "authentication_tag",
            b"invalid",
        ),
    ],
)
def test_corrupted_dependencies_block_inspection(
    environment,
    inspector,
    table,
    column,
    value,
):

    recovery_claim(environment)

    # Fixed test-only SQL identifiers.

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            f"UPDATE {table} SET {column} = ?",
            (value,),
        )

    before = snapshot(environment)

    report = inspector.inspect()

    assert report.is_blocked

    assert not report.can_remove_claim

    assert snapshot(environment) == before


@pytest.mark.parametrize(
    "table",
    [
        "credentials",
        "rotation_tasks",
        "rotation_versions",
        "recovery_journal",
    ],
)
def test_missing_dependencies_block_inspection(
    environment,
    inspector,
    table,
):

    recovery_claim(environment)

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            f"DELETE FROM {table}"
        )

    before = snapshot(environment)

    report = inspector.inspect()

    assert report.is_blocked

    assert snapshot(environment) == before


def test_claim_without_binding_blocks_inspection(
    environment,
    inspector,
):

    _, task = legacy_rotation(
        environment
    )

    insert_claim(
        environment,
        task,
    )

    before = snapshot(environment)

    assert inspector.inspect().is_blocked

    assert snapshot(environment) == before


def test_account_identity_mismatch(
    environment,
    inspector,
):

    _, task = recovery_claim(
        environment
    )

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            """
            UPDATE rotation_tasks
            SET account_id = ?
            WHERE id = ?
            """,
            (
                "different-account",
                task.id,
            ),
        )

    before = snapshot(environment)

    assert inspector.inspect().is_blocked

    assert snapshot(environment) == before


@pytest.mark.parametrize(
    "state",
    [
        RotationState.CANCELLED,
        RotationState.FAILED,
        RotationState.SAVED,
        RotationState.MANUALLY_RECONCILED,
    ],
)
def test_unsupported_claim_states(
    environment,
    inspector,
    state,
):

    _, task = pending_claim(
        environment
    )

    set_legacy_state(
        environment,
        task.id,
        state,
    )

    before = snapshot(environment)

    report = inspector.inspect()

    assert report.is_blocked

    assert snapshot(environment) == before


def test_pending_task_with_recovery_is_blocked(
    environment,
    inspector,
):

    _, task = pending_claim(
        environment
    )

    environment["journal"].stage(
        task.id,
        task.account_id,
        REPLACEMENT,
    )

    before = snapshot(environment)

    assert inspector.inspect().is_blocked

    assert snapshot(environment) == before


def test_completed_claim_requires_review(
    environment,
    inspector,
):

    _, task = pending_claim(
        environment
    )

    set_legacy_state(
        environment,
        task.id,
        RotationState.COMPLETED,
    )

    before = snapshot(environment)

    report = inspector.inspect()

    assert report.classification == (
        StaleClaimClassification.COMPLETED_REVIEW
    )

    assert report.requires_attention

    assert not report.can_remove_claim

    assert snapshot(environment) == before


def test_deferred_without_intervention_is_blocked(
    environment,
    inspector,
):

    _, task = pending_claim(
        environment
    )

    set_legacy_state(
        environment,
        task.id,
        RotationState.DEFERRED,
    )

    before = snapshot(environment)

    assert inspector.inspect().is_blocked

    assert snapshot(environment) == before


def test_active_execution_blocks_inspection(
    environment,
    inspector,
):

    pending_claim(environment)

    before = snapshot(environment)

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ):

        report = inspector.inspect()

        assert report.is_blocked

    assert snapshot(environment) == before


def test_locked_vault_blocks_inspection(
    environment,
    inspector,
):

    pending_claim(environment)

    environment["vault"].lock()

    with pytest.raises(
        StaleClaimInspectionError,
        match="vault must be unlocked",
    ):

        inspector.inspect()


def test_inspection_preserves_vault_session(
    environment,
    inspector,
):

    recovery_claim(environment)

    vault = environment["vault"]

    before = vault.session_snapshot()

    report = inspector.inspect()

    assert not report.is_blocked

    assert vault.session_snapshot() == before


def test_inspection_report_excludes_passwords(
    environment,
    inspector,
):

    recovery_claim(environment)

    report = inspector.inspect()

    assert not report.is_blocked

    assert PASSWORD not in repr(report)

    assert REPLACEMENT not in repr(report)


def test_inspection_connection_is_read_only(
    environment,
    inspector,
    monkeypatch,
):

    pending_claim(environment)

    before = snapshot(environment)

    def attempt_write(connection, lease):

        connection.execute(
            "DELETE FROM execution_claims"
        )

    monkeypatch.setattr(
        inspector,
        "_inspect",
        attempt_write,
    )

    report = inspector.inspect()

    assert report.is_blocked

    assert snapshot(environment) == before
