import sqlite3

from contextlib import closing

import pytest

from test_batch_rotation import environment

from test_queue_policy_filtering import (
    create_account,
    insert_legacy_task,
    PASSWORD,
)

from test_lifecycle_account_policy import (
    create_legacy_intervention,
)

from vaultrotate.core.account_classification import (
    AccountCategory,
)

from vaultrotate.core.action_required import (
    ActionRequiredFilter,
)

from vaultrotate.core.action_required_factory import (
    create_action_required_service,
)

from vaultrotate.core.action_required_service import (
    ActionRequiredServiceError,
)

from vaultrotate.core.authentication_challenge import (
    ChallengeType,
)

from vaultrotate.storage.inventory import (
    list_accounts,
)


@pytest.fixture
def service(environment):

    return create_action_required_service(
        environment["vault"]
    )


@pytest.mark.parametrize(
    "url, category",
    [
        ("https://chase.com", "Banking"),
        ("https://psecu.com", "Credit union"),
        ("https://irs.gov", "Tax services"),
        ("https://ssa.gov", "Social Security"),
        ("https://paypal.com", "Payment processor"),
        ("https://coinbase.com", "Cryptocurrency"),
        ("https://mychart.com", "Healthcare"),
        ("https://bitwarden.com", "Password manager"),
        ("https://id.me", "Identity verification"),
        ("https://agency.gov", "Government"),
        ("https://agency.mil", "Military and defense"),
    ],
)
def test_restricted_account_appears_without_task(
    environment,
    service,
    url,
    category,
):

    credential = create_account(
        environment,
        url,
    )

    report = service.load()

    assert report.total == 1

    assert report.restricted_count == 1

    item = report.items[0]

    assert item.account_id == credential.id

    assert item.account_category == category

    assert item.intervention_id is None

    assert item.task_id is None

    assert item.is_restricted

    assert item.manual_only

    assert not item.can_resume

    assert len(environment["queue"]) == 0


def test_unknown_account_is_manual_only(
    environment,
    service,
):

    create_account(
        environment,
        "https://example.com",
    )

    report = service.load()

    assert report.restricted_count == 0

    assert report.manual_only_count == 1

    assert report.items[0].manual_only

    assert not report.items[0].can_resume


def test_unsupported_account_is_manual_only(
    environment,
    service,
):

    create_account(
        environment,
        "https://example.com",
        category=AccountCategory.GENERAL,
    )

    report = service.load()

    assert report.restricted_count == 0

    assert report.manual_only_count == 1

    assert (
        report.items[0].restriction_reason
        == "Unsupported website"
    )


def test_user_restricted_account_displayed(
    environment,
    service,
):

    create_account(
        environment,
        "https://example.com",
        category=AccountCategory.GENERAL,
        manual_only=True,
    )

    report = service.load()

    assert report.restricted_count == 1

    assert (
        report.items[0].restriction_reason
        == "User-defined account restriction"
    )


def test_metadata_restricted_account_displayed(
    environment,
    service,
):

    create_account(
        environment,
        "https://example.com",
        category=AccountCategory.BANKING,
    )

    report = service.load()

    assert report.restricted_count == 1

    assert (
        report.items[0].account_category
        == "Banking"
    )


def test_restricted_filter(
    environment,
    service,
):

    create_account(
        environment,
        "https://chase.com",
    )

    create_account(
        environment,
        "https://example.com",
    )

    report = service.load()

    filtered = report.filtered(
        ActionRequiredFilter.RESTRICTED
    )

    assert len(filtered) == 1

    assert filtered[0].is_restricted


def test_manual_only_filter(
    environment,
    service,
):

    create_account(
        environment,
        "https://chase.com",
    )

    create_account(
        environment,
        "https://example.com",
    )

    report = service.load()

    filtered = report.filtered(
        ActionRequiredFilter.MANUAL_ONLY
    )

    assert len(filtered) == 1

    assert filtered[0].manual_only

    assert not filtered[0].is_restricted


@pytest.mark.parametrize(
    "category",
    [
        ActionRequiredFilter.TWO_FACTOR,
        ActionRequiredFilter.HUMAN_VERIFICATION,
        ActionRequiredFilter.RECOVERY,
        ActionRequiredFilter.OTHER,
    ],
)
def test_standalone_restricted_account_excluded_from_other_filters(
    environment,
    service,
    category,
):

    create_account(
        environment,
        "https://chase.com",
    )

    report = service.load()

    assert report.filtered(category) == ()


@pytest.mark.parametrize(
    "query",
    [
        "chase.com",
        "BANKING",
        "mandatory restricted domain",
        "manual rotation",
        "dummy-user",
    ],
)
def test_restricted_account_search(
    environment,
    service,
    query,
):

    create_account(
        environment,
        "https://chase.com",
    )

    report = service.load()

    assert len(
        report.filtered(
            ActionRequiredFilter.RESTRICTED,
            search=query,
        )
    ) == 1


def test_restricted_account_not_duplicated(
    environment,
    service,
):

    credential = create_account(
        environment,
        "https://chase.com",
    )

    insert_legacy_task(
        environment,
        credential,
    )

    report = service.load()

    assert report.total == 1

    assert report.restricted_count == 1


@pytest.mark.parametrize(
    "challenge",
    [
        ChallengeType.TOTP,
        ChallengeType.CAPTCHA,
    ],
)
def test_existing_intervention_cannot_resume(
    environment,
    service,
    challenge,
):

    credential = create_account(
        environment,
        "https://chase.com",
    )

    task = insert_legacy_task(
        environment,
        credential,
    )

    environment["versions"].bind(task.id)

    intervention = create_legacy_intervention(
        environment,
        task,
        challenge,
    )

    report = service.load()

    assert report.total == 1

    assert report.restricted_count == 1

    item = report.items[0]

    assert item.intervention_id == intervention.id

    assert item.is_restricted

    assert not item.can_resume

    with pytest.raises(
        ActionRequiredServiceError
    ):

        service.resume(
            intervention.id,
            confirmed=True,
        )

    assert environment["interventions"].get(
        intervention.id
    ) == intervention


def test_dashboard_does_not_create_interventions(
    environment,
    service,
):

    create_account(
        environment,
        "https://chase.com",
    )

    service.load()

    assert (
        environment["interventions"]
        .pending_count() == 0
    )


def test_report_excludes_password(
    environment,
    service,
):

    create_account(
        environment,
        "https://chase.com",
    )

    assert PASSWORD not in repr(
        service.load()
    )


def test_locked_vault_blocks_reporting(
    environment,
    service,
):

    create_account(
        environment,
        "https://chase.com",
    )

    environment["vault"].lock()

    with pytest.raises(
        ActionRequiredServiceError
    ):

        service.load()


def test_corrupted_account_blocks_reporting(
    environment,
    service,
):

    credential = create_account(
        environment,
        "https://chase.com",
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

    with pytest.raises(
        ActionRequiredServiceError
    ):

        service.load()


def test_inventory_preserves_classification(
    environment,
):

    credential = create_account(
        environment,
        "https://example.com",
        category=AccountCategory.BANKING,
        manual_only=True,
    )

    accounts = list_accounts(
        environment["vault"]
    )

    assert len(accounts) == 1

    account = accounts[0]

    assert account.id == credential.id

    assert account.category == AccountCategory.BANKING

    assert account.manual_only is True

    assert account.created_at == credential.created_at

    assert PASSWORD not in repr(account)


def test_distinct_standalone_row_identifiers(
    environment,
    service,
):

    create_account(
        environment,
        "https://chase.com",
    )

    create_account(
        environment,
        "https://irs.gov",
    )

    report = service.load()

    identifiers = {
        item.row_id
        for item in report.items
    }

    assert len(identifiers) == 2

    assert all(
        value.startswith("account:")
        for value in identifiers
    )


def test_empty_dashboard(environment, service):

    report = service.load()

    assert report.total == 0

    assert report.restricted_count == 0

    assert report.manual_only_count == 0
