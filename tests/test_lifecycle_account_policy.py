from contextlib import contextmanager

from vaultrotate.security.account_access_policy import (
    AccountOperation,
)

from vaultrotate.storage.account_policy_guard import (
    AccountAutomationDeniedError,
    require_stored_account_allowed,
)

import sqlite3

from contextlib import closing

import pytest

from test_batch_rotation import environment

from test_queue_policy_filtering import (
    create_account,
    insert_legacy_task,
    PASSWORD,
    REPLACEMENT,
)

from vaultrotate.core.rotation import RotationState

from vaultrotate.core.protected_rotation import (
    ProtectedRotationError,
)

from vaultrotate.core.rotation_deferral import (
    RotationDeferralError,
)

from vaultrotate.core.rotation_resumption import (
    RotationResumptionController,
    RotationResumptionError,
)

from vaultrotate.core.authentication_challenge import (
    ChallengeType,
    ChallengeStage,
    RotationMode,
    create_intervention,
)

from vaultrotate.storage.intervention_repository import (
    encrypt_intervention,
)

from vaultrotate.storage.rotation_commit import (
    RotationCommitError,
)

from vaultrotate.storage.execution_claim import (
    ExecutionClaimStore,
    ExecutionClaimError,
)

from vaultrotate.storage.rotation_lock import (
    rotation_execution_lock,
)




@contextmanager
def restricted_execution(environment, task, operation):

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

        # Independently exercise the actual stored
        # account policy. No authorization mocks.

        with journal._connection() as connection:

            connection.execute("BEGIN")

            with pytest.raises(
                AccountAutomationDeniedError
            ) as denied:

                require_stored_account_allowed(
                    connection,
                    journal._require_key(),
                    task.account_id,
                    operation,
                )

            assert denied.value.decision.allowed is False

            assert (
                denied.value.decision.operation
                == operation
            )

        assert claims.inspect() is None

        # Capture the database after initialization,
        # but before the attempted lifecycle operation.

        with journal._connection() as connection:

            before = tuple(connection.iterdump())

        yield lease

        with journal._connection() as connection:

            after = tuple(connection.iterdump())

        assert after == before

        assert claims.inspect() is None


RESTRICTED_URLS = (
    "https://chase.com",
    "https://irs.gov",
    "https://psecu.com",
    "https://paypal.com",
    "https://coinbase.com",
    "https://mychart.com",
    "https://bitwarden.com",
    "https://id.me",
    "https://agency.gov.uk",
    "https://agency.mil",
)


def create_legacy_rotation(
    environment,
    url,
):

    credential = create_account(
        environment,
        url,
    )

    task = insert_legacy_task(
        environment,
        credential,
    )

    environment["versions"].bind(task.id)

    return credential, task


def set_legacy_state(
    environment,
    task_id,
    state,
):

    # Construct historical rotation state.
    # This does not execute website operations.

    with closing(
        sqlite3.connect(environment["path"])
    ) as connection:

        with connection:

            result = connection.execute(
                """
                UPDATE rotation_tasks
                SET state = ?
                WHERE id = ?
                """,
                (state.value, task_id),
            )

            assert result.rowcount == 1


def create_legacy_recovery(
    environment,
    task,
    state,
):

    environment["journal"].stage(
        task.id,
        task.account_id,
        REPLACEMENT,
    )

    set_legacy_state(
        environment,
        task.id,
        state,
    )


def assert_password_preserved(
    environment,
    account_id,
):

    stored = environment["store"].get(
        account_id
    )

    assert (
        stored.password.get_secret_value()
        == PASSWORD
    )


def assert_recovery_preserved(
    environment,
    task_id,
):

    record = environment["journal"].get(
        task_id
    )

    assert record is not None

    assert (
        record.replacement_password
        .get_secret_value()
        == REPLACEMENT
    )


@pytest.mark.parametrize(
    "url",
    RESTRICTED_URLS,
)
def test_direct_staging_denied(
    environment,
    url,
):

    credential, task = create_legacy_rotation(
        environment,
        url,
    )

    with restricted_execution(
        environment,
        task,
        AccountOperation.CHANGE_PASSWORD,
    ) as lease:

        with pytest.raises(
            ProtectedRotationError,
        ):

            environment["protected"].stage_replacement(
                task.id,
                REPLACEMENT, lease=lease)

    assert environment["journal"].count() == 0

    assert environment["queue"].get(task.id) == task

    assert_password_preserved(
        environment,
        credential.id,
    )


@pytest.mark.parametrize(
    "url",
    RESTRICTED_URLS,
)
def test_replacement_release_denied(
    environment,
    url,
):

    credential, task = create_legacy_rotation(
        environment,
        url,
    )

    create_legacy_recovery(
        environment,
        task,
        RotationState.GENERATED,
    )

    with restricted_execution(
        environment,
        task,
        AccountOperation.CHANGE_PASSWORD,
    ) as lease:

        with pytest.raises(
            ProtectedRotationError,
        ):

            environment["protected"].prepare_website_change(
                task.id, lease=lease)

    assert (
        environment["queue"].get(task.id).state
        == RotationState.GENERATED
    )

    assert_recovery_preserved(
        environment,
        task.id,
    )

    assert_password_preserved(
        environment,
        credential.id,
    )


@pytest.mark.parametrize(
    "url",
    RESTRICTED_URLS,
)
def test_change_confirmation_denied(
    environment,
    url,
):

    credential, task = create_legacy_rotation(
        environment,
        url,
    )

    create_legacy_recovery(
        environment,
        task,
        RotationState.RECOVERY_REQUIRED,
    )

    with restricted_execution(
        environment,
        task,
        AccountOperation.CHANGE_PASSWORD,
    ) as lease:

        with pytest.raises(
            ProtectedRotationError,
        ):

            environment["protected"].confirm_website_changed(
                task.id, lease=lease)

    assert (
        environment["queue"].get(task.id).state
        == RotationState.RECOVERY_REQUIRED
    )

    assert_recovery_preserved(
        environment,
        task.id,
    )


@pytest.mark.parametrize(
    "url",
    RESTRICTED_URLS,
)
@pytest.mark.parametrize(
    "state",
    [
        RotationState.CHANGED,
        RotationState.RECOVERY_REQUIRED,
    ],
)
def test_verification_confirmation_denied(
    environment,
    url,
    state,
):

    credential, task = create_legacy_rotation(
        environment,
        url,
    )

    create_legacy_recovery(
        environment,
        task,
        state,
    )

    with restricted_execution(
        environment,
        task,
        AccountOperation.VERIFY_PASSWORD,
    ) as lease:

        with pytest.raises(
            ProtectedRotationError,
        ):

            environment["protected"].confirm_password_verified(
                task.id, lease=lease)

    assert (
        environment["queue"].get(task.id).state
        == state
    )

    assert_recovery_preserved(
        environment,
        task.id,
    )


@pytest.mark.parametrize(
    "url",
    RESTRICTED_URLS,
)
def test_automated_finalization_denied(
    environment,
    url,
):

    credential, task = create_legacy_rotation(
        environment,
        url,
    )

    create_legacy_recovery(
        environment,
        task,
        RotationState.VERIFIED,
    )

    with restricted_execution(
        environment,
        task,
        AccountOperation.CHANGE_PASSWORD,
    ) as lease:

        with pytest.raises(
            RotationCommitError,
        ):

            environment["committer"].finalize(
                task.id, lease=lease)

    assert (
        environment["queue"].get(task.id).state
        == RotationState.VERIFIED
    )

    assert_recovery_preserved(
        environment,
        task.id,
    )

    assert_password_preserved(
        environment,
        credential.id,
    )


@pytest.mark.parametrize(
    "challenge",
    [
        ChallengeType.TOTP,
        ChallengeType.CAPTCHA,
    ],
)
@pytest.mark.parametrize(
    "url",
    RESTRICTED_URLS,
)
def test_direct_challenge_deferral_denied(
    environment,
    url,
    challenge,
):

    credential, task = create_legacy_rotation(
        environment,
        url,
    )

    with restricted_execution(
        environment,
        task,
        AccountOperation.HANDLE_CHALLENGE,
    ) as lease:

        with pytest.raises(
            RotationDeferralError,
        ):

            environment["deferral"].defer(
                task.id,
                challenge,
                ChallengeStage.LOGIN,
                RotationMode.UNATTENDED, lease=lease)

    assert (
        environment["queue"].get(task.id)
        == task
    )

    with environment["journal"]._connection() as connection:

        count = connection.execute(
            "SELECT COUNT(*) "
            "FROM authentication_interventions"
        ).fetchone()[0]

    assert count == 0


def create_legacy_intervention(
    environment,
    task,
    challenge,
):

    intervention = create_intervention(
        task.id,
        task.account_id,
        challenge,
        ChallengeStage.LOGIN,
        RotationMode.UNATTENDED,
    )

    key = environment["journal"]._require_key()

    encrypted = encrypt_intervention(
        key,
        intervention,
    )

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            """
            INSERT INTO authentication_interventions (
                id,
                task_id,
                account_id,
                encrypted_data
            )
            VALUES (?, ?, ?, ?)
            """,
            (
                intervention.id,
                task.id,
                task.account_id,
                encrypted,
            ),
        )

        result = connection.execute(
            """
            UPDATE rotation_tasks
            SET state = ?
            WHERE id = ?
            """,
            (
                RotationState.DEFERRED.value,
                task.id,
            ),
        )

        assert result.rowcount == 1

    return intervention


@pytest.mark.parametrize(
    "challenge",
    [
        ChallengeType.TOTP,
        ChallengeType.CAPTCHA,
    ],
)
@pytest.mark.parametrize(
    "url",
    RESTRICTED_URLS,
)
def test_authentication_resumption_denied(
    environment,
    url,
    challenge,
):

    credential, task = create_legacy_rotation(
        environment,
        url,
    )

    intervention = create_legacy_intervention(
        environment,
        task,
        challenge,
    )

    controller = RotationResumptionController(
        environment["journal"],
        environment["queue"]._repository,
        environment["interventions"],
        environment["versions"],
    )

    with pytest.raises(
        RotationResumptionError,
        match="Account automation is not authorized",
    ):

        controller.resume(
            intervention.id,
            confirmed=True,
        )

    assert (
        environment["queue"].get(task.id).state
        == RotationState.DEFERRED
    )

    current = environment["interventions"].get(
        intervention.id
    )

    assert current == intervention

    assert current.is_pending


@pytest.mark.parametrize(
    "url",
    RESTRICTED_URLS,
)
def test_execution_claim_acquisition_denied(
    environment,
    url,
):

    credential, task = create_legacy_rotation(
        environment,
        url,
    )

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

        with pytest.raises(
            ExecutionClaimError,
            match="Account automation is not authorized",
        ):

            claims.acquire(
                lease,
                task.id,
            )

        assert claims.inspect() is None

    assert environment["queue"].get(task.id) == task


def test_completed_task_remains_readable(environment):

    credential, task = create_legacy_rotation(
        environment,
        "https://chase.com",
    )

    set_legacy_state(
        environment,
        task.id,
        RotationState.COMPLETED,
    )

    original = environment["queue"].get(task.id)

    assert original is not None

    assert original.state == RotationState.COMPLETED

    with restricted_execution(
        environment,
        task,
        AccountOperation.CHANGE_PASSWORD,
    ) as lease:

        with pytest.raises(RotationCommitError):

            environment["committer"].finalize(
                task.id,
                lease=lease,
            )

    assert environment["queue"].get(task.id) == original

    assert_password_preserved(
        environment,
        credential.id,
    )


def test_policy_error_excludes_passwords(
    environment,
):

    credential, task = create_legacy_rotation(
        environment,
        "https://chase.com",
    )

    with restricted_execution(
        environment,
        task,
        AccountOperation.CHANGE_PASSWORD,
    ) as lease:

        with pytest.raises(
            ProtectedRotationError
        ) as error:

            environment["protected"].stage_replacement(
                task.id,
                REPLACEMENT, lease=lease)

    assert PASSWORD not in str(error.value)

    assert REPLACEMENT not in str(error.value)
