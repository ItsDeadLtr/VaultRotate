import sqlite3

from datetime import datetime, timezone
from dataclasses import replace

import pytest

from pydantic import SecretStr

from test_batch_rotation import environment

from test_queue_policy_filtering import (
    create_account,
    insert_legacy_task,
    PASSWORD,
    REPLACEMENT,
)

from test_lifecycle_account_policy import (
    set_legacy_state,
    create_legacy_intervention,
)

from vaultrotate.core.rotation import (
    RotationState,
    transition,
)

from vaultrotate.core.account_classification import (
    AccountCategory,
)

from vaultrotate.core.authentication_challenge import (
    ChallengeType,
)

from vaultrotate.core.manual_rotation_management import (
    ManualRotationManager,
    ManualRotationManagementError,
)

from vaultrotate.storage.rotation_repository import (
    RotationRepositoryError,
)

from vaultrotate.storage.rotation_lock import (
    rotation_execution_lock,
)

from vaultrotate.storage.execution_claim import (
    ExecutionClaim,
    ExecutionClaimStore,
    encrypt_claim,
)

from vaultrotate.storage.cancellation_guard import (
    require_no_execution_claim,
    CancellationGuardError,
)


@pytest.fixture
def manager(environment):

    return ManualRotationManager(
        environment["journal"],
        environment["queue"]._repository,
    )


def legacy_rotation(
    environment,
    url="https://chase.com",
    **kwargs,
):

    credential = create_account(
        environment,
        url,
        **kwargs,
    )

    task = insert_legacy_task(
        environment,
        credential,
    )

    return credential, task


def insert_claim(
    environment,
    task,
    *,
    corrupted=False,
):

    claims = ExecutionClaimStore(
        environment["journal"],
        environment["queue"]._repository,
        environment["versions"],
    )

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ) as lease:

        claims.initialize(lease)

        claim = ExecutionClaim(
            execution_id=lease.execution_id,
            task_id=task.id,
            account_id=task.account_id,
            created_at=datetime.now(timezone.utc),
        )

        encrypted = (
            b"invalid"
            if corrupted
            else encrypt_claim(
                environment["journal"]._require_key(),
                claim,
            )
        )

        with claims._transaction(lease) as connection:

            connection.execute(
                """
                INSERT INTO execution_claims (
                    id,
                    encrypted_data
                )
                VALUES (1, ?)
                """,
                (encrypted,),
            )

    return claims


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
def test_restricted_pending_task_can_be_cancelled(
    environment,
    manager,
    url,
):

    credential, task = legacy_rotation(
        environment,
        url,
    )

    result = manager.cancel_pending(
        task.id,
        confirmed=True,
    )

    assert result.state == RotationState.CANCELLED

    assert result.account_id == credential.id

    assert result.task_id == task.id

    assert result.restriction_reason

    assert (
        environment["queue"].get(task.id).state
        == RotationState.CANCELLED
    )

    assert len(environment["queue"]) == 1

    assert environment["journal"].count() == 0


def test_unknown_account_can_be_cancelled(
    environment,
    manager,
):

    _, task = legacy_rotation(
        environment,
        "https://example.com",
    )

    result = manager.cancel_pending(
        task.id,
        confirmed=True,
    )

    assert result.state == RotationState.CANCELLED


def test_unsupported_account_can_be_cancelled(
    environment,
    manager,
):

    _, task = legacy_rotation(
        environment,
        "https://example.com",
        category=AccountCategory.GENERAL,
    )

    result = manager.cancel_pending(
        task.id,
        confirmed=True,
    )

    assert (
        result.restriction_reason
        == "Unsupported website"
    )


def test_user_restricted_account_can_be_cancelled(
    environment,
    manager,
):

    _, task = legacy_rotation(
        environment,
        "https://example.com",
        category=AccountCategory.GENERAL,
        manual_only=True,
    )

    result = manager.cancel_pending(
        task.id,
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
def test_confirmation_is_required(
    environment,
    manager,
    confirmed,
):

    _, task = legacy_rotation(environment)

    with pytest.raises(
        ManualRotationManagementError,
        match="confirmation required",
    ):

        manager.cancel_pending(
            task.id,
            confirmed=confirmed,
        )

    assert environment["queue"].get(task.id) == task


@pytest.mark.parametrize(
    "state",
    [
        state
        for state in RotationState
        if state != RotationState.PENDING
    ],
)
def test_non_pending_states_cannot_be_cancelled(
    environment,
    manager,
    state,
):

    _, task = legacy_rotation(environment)

    set_legacy_state(
        environment,
        task.id,
        state,
    )

    with pytest.raises(
        ManualRotationManagementError,
        match="Only pending rotations",
    ):

        manager.cancel_pending(
            task.id,
            confirmed=True,
        )

    assert (
        environment["queue"].get(task.id).state
        == state
    )


def test_cancellation_preserves_password(
    environment,
    manager,
):

    credential, task = legacy_rotation(
        environment
    )

    manager.cancel_pending(
        task.id,
        confirmed=True,
    )

    stored = environment["store"].get(
        credential.id
    )

    assert stored == credential


def test_manual_edit_available_after_cancellation(
    environment,
    manager,
):

    credential, task = legacy_rotation(
        environment
    )

    store = environment["store"]

    assert store.get_protection(
        credential.id
    ).is_protected

    manager.cancel_pending(
        task.id,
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

    stored = store.get(credential.id)

    assert (
        stored.password.get_secret_value()
        == REPLACEMENT
    )


def test_cancellation_preserves_version_binding(
    environment,
    manager,
):

    _, task = legacy_rotation(environment)

    versions = environment["versions"]

    original = versions.bind(task.id)

    manager.cancel_pending(
        task.id,
        confirmed=True,
    )

    assert versions.get(task.id) == original


def test_recovery_blocks_cancellation(
    environment,
    manager,
):

    _, task = legacy_rotation(environment)

    environment["journal"].stage(
        task.id,
        task.account_id,
        REPLACEMENT,
    )

    with pytest.raises(
        ManualRotationManagementError,
        match="Unresolved recovery data",
    ):

        manager.cancel_pending(
            task.id,
            confirmed=True,
        )

    assert environment["queue"].get(task.id) == task

    assert environment["journal"].count() == 1

    record = environment["journal"].get(task.id)

    assert (
        record.replacement_password.get_secret_value()
        == REPLACEMENT
    )


def test_pending_intervention_blocks_cancellation(
    environment,
    manager,
):

    _, task = legacy_rotation(environment)

    intervention = create_legacy_intervention(
        environment,
        task,
        ChallengeType.TOTP,
    )

    # Simulate inconsistent historical data:
    # pending task with an unresolved intervention.

    set_legacy_state(
        environment,
        task.id,
        RotationState.PENDING,
    )

    with pytest.raises(
        ManualRotationManagementError,
        match="unresolved authentication",
    ):

        manager.cancel_pending(
            task.id,
            confirmed=True,
        )

    assert environment["interventions"].get(
        intervention.id
    ) == intervention


@pytest.mark.parametrize(
    "corrupted",
    [False, True],
)
def test_execution_claim_blocks_cancellation(
    environment,
    manager,
    corrupted,
):

    _, task = legacy_rotation(environment)

    insert_claim(
        environment,
        task,
        corrupted=corrupted,
    )

    with pytest.raises(
        ManualRotationManagementError,
        match="unresolved execution claim",
    ):

        manager.cancel_pending(
            task.id,
            confirmed=True,
        )

    assert environment["queue"].get(task.id) == task

    with environment["journal"]._connection() as connection:

        count = connection.execute(
            "SELECT COUNT(*) FROM execution_claims"
        ).fetchone()[0]

    assert count == 1


def test_unrelated_execution_claim_blocks_cancellation(
    environment,
    manager,
):

    _, task = legacy_rotation(
        environment,
        "https://chase.com",
    )

    _, other = legacy_rotation(
        environment,
        "https://irs.gov",
    )

    insert_claim(
        environment,
        other,
    )

    with pytest.raises(
        ManualRotationManagementError,
        match="unresolved execution claim",
    ):

        manager.cancel_pending(
            task.id,
            confirmed=True,
        )

    assert environment["queue"].get(task.id) == task

    assert environment["queue"].get(other.id) == other


@pytest.mark.parametrize(
    "target",
    [
        RotationState.CANCELLED,
        RotationState.FAILED,
    ],
)
def test_generic_transition_cannot_bypass_claim_guard(
    environment,
    target,
):

    _, task = legacy_rotation(environment)

    insert_claim(
        environment,
        task,
    )

    updated = transition(
        task,
        target,
    )

    repository = environment["queue"]._repository

    with pytest.raises(
        RotationRepositoryError,
        match="unresolved execution claim",
    ):

        repository.update(
            task,
            updated,
        )

    assert repository.get(task.id) == task


@pytest.mark.parametrize(
    "corrupted",
    [False, True],
)
def test_missing_or_corrupted_credential_blocks_cancellation(
    environment,
    manager,
    corrupted,
):

    credential, task = legacy_rotation(
        environment
    )

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        if corrupted:

            connection.execute(
                """
                UPDATE credentials
                SET encrypted_data = ?
                WHERE id = ?
                """,
                (b"invalid", credential.id),
            )

        else:

            connection.execute(
                "DELETE FROM credentials WHERE id = ?",
                (credential.id,),
            )

    with pytest.raises(
        ManualRotationManagementError,
        match="policy could not be authenticated",
    ):

        manager.cancel_pending(
            task.id,
            confirmed=True,
        )

    assert environment["queue"].get(task.id) == task


def test_locked_vault_blocks_cancellation(
    environment,
    manager,
):

    _, task = legacy_rotation(environment)

    environment["vault"].lock()

    with pytest.raises(
        ManualRotationManagementError,
        match="vault must be unlocked",
    ):

        manager.cancel_pending(
            task.id,
            confirmed=True,
        )


def test_existing_execution_lock_blocks_cancellation(
    environment,
    manager,
):

    _, task = legacy_rotation(environment)

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ):

        with pytest.raises(
            ManualRotationManagementError
        ):

            manager.cancel_pending(
                task.id,
                confirmed=True,
            )

    assert environment["queue"].get(task.id) == task


def test_missing_task_rejected(manager):

    with pytest.raises(
        ManualRotationManagementError,
        match="Rotation task not found",
    ):

        manager.cancel_pending(
            "missing-task",
            confirmed=True,
        )


@pytest.mark.parametrize(
    "task_id",
    [None, "", " ", 123, True, "x" * 257],
)
def test_invalid_task_identifier_rejected(
    manager,
    task_id,
):

    with pytest.raises(
        ManualRotationManagementError,
        match="Invalid rotation identifier",
    ):

        manager.cancel_pending(
            task_id,
            confirmed=True,
        )


def test_cancellation_cannot_be_repeated(
    environment,
    manager,
):

    _, task = legacy_rotation(environment)

    manager.cancel_pending(
        task.id,
        confirmed=True,
    )

    with pytest.raises(
        ManualRotationManagementError
    ):

        manager.cancel_pending(
            task.id,
            confirmed=True,
        )


def test_result_excludes_passwords(
    environment,
    manager,
):

    _, task = legacy_rotation(environment)

    result = manager.cancel_pending(
        task.id,
        confirmed=True,
    )

    assert PASSWORD not in repr(result)

    assert REPLACEMENT not in repr(result)


def test_claim_guard_requires_transaction():

    connection = sqlite3.connect(":memory:")

    try:

        with pytest.raises(
            CancellationGuardError,
            match="active transaction",
        ):

            require_no_execution_claim(
                connection
            )

    finally:

        connection.close()


def test_legacy_database_without_claim_table():

    connection = sqlite3.connect(":memory:")

    try:

        connection.execute("BEGIN IMMEDIATE")

        require_no_execution_claim(
            connection
        )

    finally:

        connection.close()
