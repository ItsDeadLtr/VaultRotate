from vaultrotate.core.rotation import RotationState
from vaultrotate.core.rotation_deferral import RotationDeferralError
from vaultrotate.storage.claim_resolution_history import read_resolution

import secrets
import sqlite3

from dataclasses import replace
from datetime import datetime, timezone

import pytest

from test_batch_rotation import (
    environment,
    add_account,
    MASTER,
    REPLACEMENT,
)

from vaultrotate.core.authentication_challenge import (
    ChallengeType,
    ChallengeStage,
    RotationMode,
)

from vaultrotate.storage.rotation_lock import (
    rotation_execution_lock,
)

from vaultrotate.storage.execution_claim import (
    ExecutionClaim,
    ExecutionClaimError,
    ExecutionClaimConflictError,
    ExecutionClaimStore,
    derive_claim_key,
    encrypt_claim,
    decrypt_claim,
)


@pytest.fixture
def claims(environment):

    return ExecutionClaimStore(
        environment["journal"],
        environment["queue"]._repository,
        environment["versions"],
    )


def acquire_lock(environment):

    return rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    )


def create_task(environment):

    task = add_account(
        environment,
        "claim-test",
    )

    environment["versions"].bind(task.id)

    return task


def create_claim(environment, claims, lease):

    claims.initialize(lease)

    task = create_task(environment)

    claim = claims.acquire(
        lease,
        task.id,
    )

    return task, claim


def sample_claim():

    return ExecutionClaim(
        execution_id=secrets.token_hex(32),
        task_id="dummy-task",
        account_id="dummy-account",
        created_at=datetime.now(timezone.utc),
    )


def test_claim_encryption_roundtrip():

    key = secrets.token_bytes(32)

    claim = sample_claim()

    encrypted = encrypt_claim(key, claim)

    assert decrypt_claim(key, encrypted) == claim


def test_claim_encryption_uses_random_nonce():

    key = secrets.token_bytes(32)

    claim = sample_claim()

    assert (
        encrypt_claim(key, claim)
        != encrypt_claim(key, claim)
    )


def test_claim_does_not_contain_plaintext():

    key = secrets.token_bytes(32)

    claim = sample_claim()

    encrypted = encrypt_claim(key, claim)

    assert claim.task_id.encode() not in encrypted

    assert claim.account_id.encode() not in encrypted

    assert claim.execution_id.encode() not in encrypted


def test_incorrect_key_rejected():

    claim = sample_claim()

    encrypted = encrypt_claim(
        secrets.token_bytes(32),
        claim,
    )

    with pytest.raises(ExecutionClaimError):

        decrypt_claim(
            secrets.token_bytes(32),
            encrypted,
        )


def test_tampered_ciphertext_rejected():

    key = secrets.token_bytes(32)

    encrypted = encrypt_claim(
        key,
        sample_claim(),
    )

    changed = (
        encrypted[:-1]
        + bytes([encrypted[-1] ^ 1])
    )

    with pytest.raises(ExecutionClaimError):

        decrypt_claim(key, changed)


@pytest.mark.parametrize(
    "key",
    [
        None,
        b"",
        b"short",
        "invalid",
    ],
)
def test_invalid_key_rejected(key):

    with pytest.raises(ExecutionClaimError):

        derive_claim_key(key)


@pytest.mark.parametrize(
    "execution_id",
    [
        "",
        "invalid",
        "x" * 64,
        None,
    ],
)
def test_invalid_execution_identifier(execution_id):

    claim = replace(
        sample_claim(),
        execution_id=execution_id,
    )

    with pytest.raises(ExecutionClaimError):

        encrypt_claim(
            secrets.token_bytes(32),
            claim,
        )


def test_invalid_timestamp_rejected():

    claim = replace(
        sample_claim(),
        created_at=datetime.now(),
    )

    with pytest.raises(ExecutionClaimError):

        encrypt_claim(
            secrets.token_bytes(32),
            claim,
        )


def test_initialize_empty_store(environment, claims):

    with acquire_lock(environment) as lease:

        claims.initialize(lease)

        assert claims.inspect() is None


def test_claim_acquisition(environment, claims):

    with acquire_lock(environment) as lease:

        task, claim = create_claim(
            environment,
            claims,
            lease,
        )

        assert claim.task_id == task.id

        assert claim.account_id == task.account_id

        assert claim.execution_id == lease.execution_id

        assert claims.inspect() == claim


def test_missing_lease_rejected(environment, claims):

    with pytest.raises(ExecutionClaimError):

        claims.initialize(None)


def test_unbound_lease_rejected(environment, claims):

    with rotation_execution_lock(
        environment["path"]
    ) as lease:

        with pytest.raises(ExecutionClaimError):

            claims.initialize(lease)


def test_duplicate_claim_rejected(environment, claims):

    with acquire_lock(environment) as lease:

        task, original = create_claim(
            environment,
            claims,
            lease,
        )

        with pytest.raises(ExecutionClaimConflictError):

            claims.acquire(
                lease,
                task.id,
            )

        assert claims.inspect() == original


def test_second_account_claim_rejected(
    environment,
    claims,
):

    with acquire_lock(environment) as lease:

        first, original = create_claim(
            environment,
            claims,
            lease,
        )

        second = add_account(
            environment,
            "second-account",
        )

        environment["versions"].bind(second.id)

        with pytest.raises(ExecutionClaimConflictError):

            claims.acquire(
                lease,
                second.id,
            )

        assert claims.inspect() == original


def test_claim_requires_version_binding(
    environment,
    claims,
):

    task = add_account(
        environment,
        "unbound-account",
    )

    with acquire_lock(environment) as lease:

        claims.initialize(lease)

        from vaultrotate.storage.rotation_version import (
            RotationVersionError,
        )

        with pytest.raises(RotationVersionError):

            claims.acquire(
                lease,
                task.id,
            )

        assert claims.inspect() is None


def test_claim_persists_after_lock_release(
    environment,
    claims,
):

    with acquire_lock(environment) as lease:

        task, original = create_claim(
            environment,
            claims,
            lease,
        )

    assert claims.inspect() == original


def test_new_owner_cannot_overwrite_abandoned_claim(
    environment,
    claims,
):

    with acquire_lock(environment) as lease:

        task, original = create_claim(
            environment,
            claims,
            lease,
        )

    with acquire_lock(environment) as new_lease:

        assert (
            new_lease.execution_id
            != original.execution_id
        )

        with pytest.raises(ExecutionClaimConflictError):

            claims.acquire(
                new_lease,
                task.id,
            )

    assert claims.inspect() == original


def test_claim_validation_requires_transaction(
    environment,
    claims,
):

    with acquire_lock(environment) as lease:

        task, claim = create_claim(
            environment,
            claims,
            lease,
        )

        with sqlite3.connect(
            environment["path"]
        ) as connection:

            with pytest.raises(ExecutionClaimError):

                claims.require_current(
                    connection,
                    lease,
                    task.id,
                    task.account_id,
                )


def test_current_owner_validates(environment, claims):

    with acquire_lock(environment) as lease:

        task, original = create_claim(
            environment,
            claims,
            lease,
        )

        with environment[
            "journal"
        ]._connection() as connection:

            connection.execute("BEGIN IMMEDIATE")

            assert claims.require_current(
                connection,
                lease,
                task.id,
                task.account_id,
            ) == original


def test_wrong_account_rejected(environment, claims):

    with acquire_lock(environment) as lease:

        task, claim = create_claim(
            environment,
            claims,
            lease,
        )

        with environment[
            "journal"
        ]._connection() as connection:

            connection.execute("BEGIN IMMEDIATE")

            with pytest.raises(ExecutionClaimError):

                claims.require_current(
                    connection,
                    lease,
                    task.id,
                    "wrong-account",
                )


def test_wrong_task_rejected(environment, claims):

    with acquire_lock(environment) as lease:

        task, claim = create_claim(
            environment,
            claims,
            lease,
        )

        with environment[
            "journal"
        ]._connection() as connection:

            connection.execute("BEGIN IMMEDIATE")

            with pytest.raises(ExecutionClaimError):

                claims.require_current(
                    connection,
                    lease,
                    "wrong-task",
                    task.account_id,
                )


def test_new_lease_cannot_validate_previous_claim(
    environment,
    claims,
):

    with acquire_lock(environment) as lease:

        task, original = create_claim(
            environment,
            claims,
            lease,
        )

    with acquire_lock(environment) as new_lease:

        with environment[
            "journal"
        ]._connection() as connection:

            connection.execute("BEGIN IMMEDIATE")

            with pytest.raises(ExecutionClaimError):

                claims.require_current(
                    connection,
                    new_lease,
                    task.id,
                    task.account_id,
                )


def test_session_invalidation_preserves_claim(
    environment,
    claims,
):

    with acquire_lock(environment) as lease:

        task, original = create_claim(
            environment,
            claims,
            lease,
        )

        vault = environment["vault"]

        vault.lock()

        assert vault.unlock(MASTER)

        with pytest.raises(ExecutionClaimError):

            claims.resolve(
                lease,
                task.id,
            )

        assert claims.inspect() == original


def test_pending_claim_cannot_be_resolved(
    environment,
    claims,
):

    with acquire_lock(environment) as lease:

        task, original = create_claim(
            environment,
            claims,
            lease,
        )

        with pytest.raises(ExecutionClaimError):

            claims.resolve(
                lease,
                task.id,
            )

        assert claims.inspect() == original


def test_completed_claim_can_be_resolved(
    environment,
    claims,
):

    with acquire_lock(environment) as lease:

        task, original = create_claim(
            environment,
            claims,
            lease,
        )

        protected = environment["protected"]

        protected.stage_replacement(
            task.id,
            REPLACEMENT,
            lease=lease,
        )

        protected.prepare_website_change(task.id, lease=lease)

        protected.confirm_website_changed(task.id, lease=lease)

        protected.confirm_password_verified(task.id, lease=lease)

        environment["committer"].finalize(task.id, lease=lease)

        with pytest.raises(ExecutionClaimError):

            claims.resolve(
                lease,
                task.id,
            )

        with environment["journal"]._connection() as connection:

            connection.execute("BEGIN")

            record = read_resolution(
                connection,
                environment["journal"]._require_key(),
                original.execution_id,
            )

        assert record is not None
        assert record.task_id == task.id
        assert record.account_id == task.account_id

        assert claims.inspect() is None


def test_deferred_claim_can_be_resolved(
    environment,
    claims,
):

    with acquire_lock(environment) as lease:

        task, original = create_claim(
            environment,
            claims,
            lease,
        )

        environment["deferral"].defer(
            task.id,
            ChallengeType.TOTP,
            ChallengeStage.LOGIN,
            RotationMode.UNATTENDED,
            lease=lease,
        )

        with pytest.raises(ExecutionClaimError):

            claims.resolve(
                lease,
                task.id,
            )

        with environment["journal"]._connection() as connection:

            connection.execute("BEGIN")

            record = read_resolution(
                connection,
                environment["journal"]._require_key(),
                original.execution_id,
            )

        assert record is not None
        assert record.task_id == task.id
        assert record.account_id == task.account_id

        assert claims.inspect() is None


def test_recovery_prevents_claim_resolution(
    environment,
    claims,
):

    with acquire_lock(environment) as lease:

        task, original = create_claim(
            environment,
            claims,
            lease,
        )

        environment["protected"].stage_replacement(
            task.id,
            REPLACEMENT,
            lease=lease,
        )

        with pytest.raises(ExecutionClaimError):

            claims.resolve(
                lease,
                task.id,
            )

        assert claims.inspect() == original

        assert environment["journal"].count() == 1


def test_corrupted_claim_rejected(environment, claims):

    with acquire_lock(environment) as lease:

        task, original = create_claim(
            environment,
            claims,
            lease,
        )

        with sqlite3.connect(
            environment["path"]
        ) as connection:

            connection.execute(
                """
                UPDATE execution_claims
                SET encrypted_data = ?
                WHERE id = 1
                """,
                (b"corrupted-claim",),
            )

        with pytest.raises(ExecutionClaimError):

            claims.inspect()

        with pytest.raises(ExecutionClaimError):

            claims.initialize(lease)


def test_claim_resolution_rollback(
    environment,
    claims,
):

    with acquire_lock(environment) as lease:

        task, original = create_claim(
            environment,
            claims,
            lease,
        )

        with sqlite3.connect(
            environment["path"]
        ) as connection:

            connection.execute(
                """
                CREATE TRIGGER block_claim_delete
                BEFORE DELETE ON execution_claims
                BEGIN
                    SELECT RAISE(
                        ABORT,
                        'Simulated claim deletion failure'
                    );
                END
                """
            )

        with environment["journal"]._connection() as connection:

            before = tuple(connection.iterdump())

        with pytest.raises(RotationDeferralError):

            environment["deferral"].defer(
                task.id,
                ChallengeType.TOTP,
                ChallengeStage.LOGIN,
                RotationMode.UNATTENDED,
                lease=lease,
            )

        with environment["journal"]._connection() as connection:

            after = tuple(connection.iterdump())

        assert before == after

        assert claims.inspect() == original

        assert environment["interventions"].count() == 0

        assert environment["journal"].count() == 0

        assert (
            environment["queue"].get(task.id).state
            == RotationState.PENDING
        )


def test_claim_survives_vault_reopen(
    environment,
    claims,
):

    with acquire_lock(environment) as lease:

        task, original = create_claim(
            environment,
            claims,
            lease,
        )

    vault = environment["vault"]

    vault.lock()

    assert vault.unlock(MASTER)

    assert claims.inspect() == original

@pytest.mark.parametrize(
    "state",
    [
        RotationState.COMPLETED,
        RotationState.DEFERRED,
    ],
)
def test_legacy_resolution_cannot_delete_claim(
    environment,
    claims,
    state,
):

    with acquire_lock(environment) as lease:

        task, original = create_claim(
            environment,
            claims,
            lease,
        )

        with sqlite3.connect(
            environment["path"]
        ) as connection:

            connection.execute(
                """
                UPDATE rotation_tasks
                SET state = ?
                WHERE id = ?
                """,
                (state.value, task.id),
            )

        with environment["journal"]._connection() as connection:

            before = tuple(connection.iterdump())

        with pytest.raises(
            ExecutionClaimError,
            match=(
                "Independent execution claim "
                "resolution is disabled"
            ),
        ):

            claims.resolve(
                lease,
                task.id,
            )

        with environment["journal"]._connection() as connection:

            after = tuple(connection.iterdump())

        assert after == before

        assert claims.inspect() == original
