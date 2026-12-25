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

from vaultrotate.core.account_classification import (
    AccountCategory,
)

from vaultrotate.security.account_access_policy import (
    AccountOperation,
)

from vaultrotate.storage.rotation_lock import (
    rotation_execution_lock,
)

from vaultrotate.storage.execution_account_guard import (
    ExecutionAccountGuardError,
    RestrictedAccountExecutionError,
    require_execution_account_allowed,
)


def acquire_lock(environment):

    return rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    )


def authorize(
    environment,
    lease,
    task_id,
    operation=AccountOperation.AUTHENTICATE,
):

    return require_execution_account_allowed(
        environment["journal"],
        lease,
        task_id,
        operation,
    )


@pytest.mark.parametrize(
    "operation",
    list(AccountOperation),
)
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
def test_restricted_execution_denied(
    environment,
    url,
    operation,
):

    credential = create_account(
        environment,
        url,
    )

    task = insert_legacy_task(
        environment,
        credential,
    )

    with acquire_lock(environment) as lease:

        with pytest.raises(
            RestrictedAccountExecutionError
        ) as error:

            authorize(
                environment,
                lease,
                task.id,
                operation,
            )

        assert (
            error.value.decision
            .is_mandatory_restriction
        )


@pytest.mark.parametrize(
    "operation",
    list(AccountOperation),
)
def test_unknown_account_execution_denied(
    environment,
    operation,
):

    credential = create_account(
        environment,
        "https://example.com",
    )

    task = insert_legacy_task(
        environment,
        credential,
    )

    with acquire_lock(environment) as lease:

        with pytest.raises(
            RestrictedAccountExecutionError
        ):

            authorize(
                environment,
                lease,
                task.id,
                operation,
            )


@pytest.mark.parametrize(
    "operation",
    list(AccountOperation),
)
def test_manual_only_execution_denied(
    environment,
    operation,
):

    credential = create_account(
        environment,
        "https://example.com",
        category=AccountCategory.GENERAL,
        manual_only=True,
    )

    task = insert_legacy_task(
        environment,
        credential,
    )

    with acquire_lock(environment) as lease:

        with pytest.raises(
            RestrictedAccountExecutionError
        ):

            authorize(
                environment,
                lease,
                task.id,
                operation,
            )


def test_dummy_domain_denied_in_production(
    environment,
):

    credential = create_account(
        environment,
        "https://example.invalid",
    )

    task = insert_legacy_task(
        environment,
        credential,
    )

    with acquire_lock(environment) as lease:

        with pytest.raises(
            RestrictedAccountExecutionError
        ):

            authorize(
                environment,
                lease,
                task.id,
            )


def test_missing_task_rejected(environment):

    with acquire_lock(environment) as lease:

        with pytest.raises(
            ExecutionAccountGuardError,
            match="rotation task is missing",
        ):

            authorize(
                environment,
                lease,
                "missing-task",
            )


def test_missing_lease_rejected(environment):

    credential = create_account(
        environment,
        "https://chase.com",
    )

    task = insert_legacy_task(
        environment,
        credential,
    )

    with pytest.raises(
        ExecutionAccountGuardError
    ):

        authorize(
            environment,
            None,
            task.id,
        )


def test_expired_lease_rejected(environment):

    credential = create_account(
        environment,
        "https://chase.com",
    )

    task = insert_legacy_task(
        environment,
        credential,
    )

    with acquire_lock(environment) as lease:
        pass

    with pytest.raises(
        ExecutionAccountGuardError
    ):

        authorize(
            environment,
            lease,
            task.id,
        )


def test_invalidated_session_rejected(environment):

    credential = create_account(
        environment,
        "https://chase.com",
    )

    task = insert_legacy_task(
        environment,
        credential,
    )

    with acquire_lock(environment) as lease:

        environment["vault"].lock()

        with pytest.raises(
            ExecutionAccountGuardError
        ):

            authorize(
                environment,
                lease,
                task.id,
            )


def test_corrupted_credential_rejected(environment):

    credential = create_account(
        environment,
        "https://example.com",
    )

    task = insert_legacy_task(
        environment,
        credential,
    )

    with closing(
        sqlite3.connect(environment["path"])
    ) as connection:

        with connection:

            connection.execute(
                """
                UPDATE credentials
                SET encrypted_data = ?
                WHERE id = ?
                """,
                (b"invalid", credential.id),
            )

    with acquire_lock(environment) as lease:

        with pytest.raises(
            ExecutionAccountGuardError
        ):

            authorize(
                environment,
                lease,
                task.id,
            )


def test_missing_credential_rejected(environment):

    credential = create_account(
        environment,
        "https://example.com",
    )

    task = insert_legacy_task(
        environment,
        credential,
    )

    with closing(
        sqlite3.connect(environment["path"])
    ) as connection:

        with connection:

            connection.execute(
                "DELETE FROM credentials WHERE id = ?",
                (credential.id,),
            )

    with acquire_lock(environment) as lease:

        with pytest.raises(
            ExecutionAccountGuardError
        ):

            authorize(
                environment,
                lease,
                task.id,
            )


def test_denial_preserves_password(environment):

    credential = create_account(
        environment,
        "https://chase.com",
    )

    task = insert_legacy_task(
        environment,
        credential,
    )

    with acquire_lock(environment) as lease:

        with pytest.raises(
            RestrictedAccountExecutionError
        ):

            authorize(
                environment,
                lease,
                task.id,
            )

    stored = environment["store"].get(
        credential.id
    )

    assert (
        stored.password.get_secret_value()
        == PASSWORD
    )


def test_denial_preserves_rotation_task(environment):

    credential = create_account(
        environment,
        "https://irs.gov",
    )

    task = insert_legacy_task(
        environment,
        credential,
    )

    with acquire_lock(environment) as lease:

        with pytest.raises(
            RestrictedAccountExecutionError
        ):

            authorize(
                environment,
                lease,
                task.id,
            )

    assert environment["queue"].get(task.id) == task


def test_denial_preserves_recovery(environment):

    credential = create_account(
        environment,
        "https://chase.com",
    )

    task = insert_legacy_task(
        environment,
        credential,
    )

    environment["journal"].stage(
        task.id,
        task.account_id,
        REPLACEMENT,
    )

    with acquire_lock(environment) as lease:

        with pytest.raises(
            RestrictedAccountExecutionError
        ):

            authorize(
                environment,
                lease,
                task.id,
            )

    recovery = environment["journal"].get(
        task.id
    )

    assert (
        recovery.replacement_password
        .get_secret_value()
        == REPLACEMENT
    )


@pytest.mark.parametrize(
    "task_id",
    [None, "", " ", 123, "x" * 257],
)
def test_invalid_task_identifier_rejected(
    environment,
    task_id,
):

    with acquire_lock(environment) as lease:

        with pytest.raises(
            ExecutionAccountGuardError
        ):

            authorize(
                environment,
                lease,
                task_id,
            )


@pytest.mark.parametrize(
    "operation",
    [None, True, 123, "authenticate"],
)
def test_invalid_operation_rejected(
    environment,
    operation,
):

    with acquire_lock(environment) as lease:

        with pytest.raises(
            ExecutionAccountGuardError
        ):

            authorize(
                environment,
                lease,
                "dummy-task",
                operation,
            )


def test_denial_does_not_expose_password(environment):

    credential = create_account(
        environment,
        "https://chase.com",
    )

    task = insert_legacy_task(
        environment,
        credential,
    )

    with acquire_lock(environment) as lease:

        with pytest.raises(
            RestrictedAccountExecutionError
        ) as error:

            authorize(
                environment,
                lease,
                task.id,
            )

        assert PASSWORD not in str(error.value)

        assert PASSWORD not in repr(
            error.value.decision
        )
