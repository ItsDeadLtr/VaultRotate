from datetime import datetime, timezone
from vaultrotate.storage.execution_claim import (
    ExecutionClaim,
    encrypt_claim,
)

import sqlite3

from contextlib import closing

import pytest

from test_batch_rotation import environment

from vaultrotate.core.models import Credential

from vaultrotate.core.rotation import (
    RotationState,
    create_rotation_task,
)

from vaultrotate.core.account_classification import (
    AccountCategory,
)

from vaultrotate.security.security_analysis import (
    analyze_credentials,
)

from vaultrotate.storage.rotation_repository import (
    RotationRepositoryError,
)

from vaultrotate.storage.rotation_lock import (
    rotation_execution_lock,
)

from vaultrotate.storage.execution_claim import (
    ExecutionClaimStore,
)


PASSWORD = "Dummy-Original-Password!2026"

REPLACEMENT = "Dummy-Replacement-Password!2026"


def create_account(
    environment,
    url,
    category=AccountCategory.UNKNOWN,
    manual_only=False,
):

    credential = Credential(
        name="Dummy Account",
        url=url,
        username="dummy-user",
        password=PASSWORD,
        category=category,
        manual_only=manual_only,
    )

    environment["store"].add(credential)

    return credential


def insert_legacy_task(
    environment,
    credential,
    risk_score=100,
):

    # Simulate a rotation task created before
    # account policy enforcement was introduced.
    #
    # Test fixture construction only.

    task = create_rotation_task(
        credential.id,
        risk_score,
    )

    with closing(
        sqlite3.connect(environment["path"])
    ) as connection:

        with connection:

            connection.execute(
                """
                INSERT INTO rotation_tasks (
                    id,
                    account_id,
                    risk_score,
                    state,
                    created_at,
                    updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    task.id,
                    task.account_id,
                    task.risk_score,
                    task.state.value,
                    task.created_at.isoformat(),
                    task.updated_at.isoformat(),
                ),
            )

    return task


@pytest.mark.parametrize(
    "url",
    [
        "https://chase.com",
        "https://irs.gov",
        "https://psecu.com",
        "https://paypal.com",
        "https://coinbase.com",
        "https://mychart.com",
        "https://bitwarden.com",
        "https://agency.gov",
        "https://agency.mil",
        "https://secure.chase.com",
    ],
)
def test_legacy_restricted_task_excluded(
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

    queue = environment["queue"]

    assert queue.pending_tasks() == ()

    assert queue.next_pending() is None

    assert queue.get(task.id) == task


def test_unknown_legacy_task_excluded(environment):

    credential = create_account(
        environment,
        "https://example.com",
    )

    insert_legacy_task(
        environment,
        credential,
    )

    assert environment["queue"].pending_tasks() == ()


def test_unsupported_legacy_task_excluded(environment):

    credential = create_account(
        environment,
        "https://example.com",
        category=AccountCategory.GENERAL,
    )

    insert_legacy_task(
        environment,
        credential,
    )

    assert environment["queue"].next_pending() is None


def test_manual_only_legacy_task_excluded(environment):

    credential = create_account(
        environment,
        "https://example.com",
        category=AccountCategory.GENERAL,
        manual_only=True,
    )

    insert_legacy_task(
        environment,
        credential,
    )

    assert environment["queue"].pending_tasks() == ()


def test_restricted_category_excluded(environment):

    credential = create_account(
        environment,
        "https://example.com",
        category=AccountCategory.BANKING,
    )

    insert_legacy_task(
        environment,
        credential,
    )

    assert environment["queue"].next_pending() is None


def test_blocked_tasks_remain_visible(environment):

    credential = create_account(
        environment,
        "https://chase.com",
    )

    task = insert_legacy_task(
        environment,
        credential,
    )

    blocked = environment["queue"].blocked_pending_tasks()

    assert len(blocked) == 1

    blocked_task, reason = blocked[0]

    assert blocked_task == task

    assert reason == "Mandatory restricted domain"


def test_blocked_task_state_unchanged(environment):

    credential = create_account(
        environment,
        "https://irs.gov",
    )

    task = insert_legacy_task(
        environment,
        credential,
    )

    environment["queue"].pending_tasks()

    current = environment["queue"].get(task.id)

    assert current.state == RotationState.PENDING

    assert current == task


def test_blocked_tasks_preserve_priority_order(
    environment,
):

    first = create_account(
        environment,
        "https://chase.com",
    )

    second = create_account(
        environment,
        "https://irs.gov",
    )

    low = insert_legacy_task(
        environment,
        first,
        risk_score=30,
    )

    high = insert_legacy_task(
        environment,
        second,
        risk_score=100,
    )

    blocked = environment["queue"].blocked_pending_tasks()

    assert tuple(
        task.id for task, _ in blocked
    ) == (high.id, low.id)


def test_filtering_preserves_original_password(
    environment,
):

    credential = create_account(
        environment,
        "https://chase.com",
    )

    insert_legacy_task(
        environment,
        credential,
    )

    environment["queue"].pending_tasks()

    stored = environment["store"].get(
        credential.id
    )

    assert stored.password.get_secret_value() == PASSWORD


def test_filtering_preserves_recovery_record(
    environment,
):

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

    assert environment["queue"].next_pending() is None

    assert environment["journal"].count() == 1

    recovery = environment["journal"].get(task.id)

    assert (
        recovery.replacement_password.get_secret_value()
        == REPLACEMENT
    )


def test_filtering_preserves_existing_claim(
    environment,
):

    credential = create_account(
        environment,
        "https://chase.com",
    )

    task = insert_legacy_task(
        environment,
        credential,
    )

    versions = environment["versions"]

    versions.bind(task.id)

    claims = ExecutionClaimStore(
        environment["journal"],
        environment["queue"]._repository,
        versions,
    )

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ) as lease:

        claims.initialize(lease)

        # Construct a pre-policy claim directly.
        # Test fixture construction only.
        original = ExecutionClaim(
            execution_id=lease.execution_id,
            task_id=task.id,
            account_id=task.account_id,
            created_at=datetime.now(timezone.utc),
        )

        with claims._transaction(lease) as connection:

            connection.execute(
                "INSERT INTO execution_claims "
                "(id, encrypted_data) VALUES (1, ?)",
                (encrypt_claim(
                    environment['journal']._require_key(),
                    original,
                ),),
            )

        assert environment["queue"].next_pending() is None

        assert claims.inspect() == original


def test_missing_credential_stops_selection(environment):

    credential = create_account(
        environment,
        "https://example.com",
    )

    insert_legacy_task(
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

    with pytest.raises(RotationRepositoryError):

        environment["queue"].next_pending()


def test_corrupted_credential_stops_selection(
    environment,
):

    credential = create_account(
        environment,
        "https://example.com",
    )

    insert_legacy_task(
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

    with pytest.raises(RotationRepositoryError):

        environment["queue"].next_pending()


def test_empty_queue_has_no_blocked_tasks(
    environment,
):

    assert (
        environment["queue"].blocked_pending_tasks()
        == ()
    )


def test_bulk_population_skips_denied_accounts(
    environment,
):

    credentials = []

    for url in [
        "https://chase.com",
        "https://irs.gov",
        "https://example.com",
    ]:

        credential = Credential(
            name="Dummy Account",
            url=url,
            username="dummy",
            password="password",
        )

        environment["store"].add(credential)

        credentials.append(credential)

    report = analyze_credentials(credentials)

    added = environment["queue"].populate_from_report(
        report
    )

    assert added == ()

    assert len(environment["queue"]) == 0

    assert environment["store"].count() == 3


def test_bulk_population_preserves_all_credentials(
    environment,
):

    credential = Credential(
        name="Dummy Bank Account",
        url="https://chase.com",
        username="dummy",
        password="password",
    )

    environment["store"].add(credential)

    report = analyze_credentials([credential])

    environment["queue"].populate_from_report(
        report
    )

    assert environment["store"].get(
        credential.id
    ) is not None

    assert environment["journal"].count() == 0


def test_blocked_task_report_excludes_password(
    environment,
):

    credential = create_account(
        environment,
        "https://chase.com",
    )

    insert_legacy_task(
        environment,
        credential,
    )

    blocked = environment["queue"].blocked_pending_tasks()

    assert PASSWORD not in repr(blocked)
