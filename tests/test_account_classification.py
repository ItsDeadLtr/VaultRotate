import pytest

from vaultrotate.core.account_classification import (
    AccountCategory,
    AccountClassification,
    AccountClassificationError,
    AccessDecision,
    ClassificationSource,
    RESTRICTED_CATEGORIES,
)


@pytest.mark.parametrize(
    "category",
    sorted(
        RESTRICTED_CATEGORIES,
        key=lambda item: item.value,
    ),
)
def test_restricted_category_is_mandatory(category):

    classification = AccountClassification(
        category=category,
        source=ClassificationSource.DOMAIN_REGISTRY,
        hostname="example.com",
    )

    assert classification.is_mandatory_restricted

    assert classification.is_restricted

    assert classification.requires_manual_rotation

    assert not classification.is_automation_candidate

    assert (
        classification.decision
        == AccessDecision.RESTRICTED
    )


@pytest.mark.parametrize(
    "category",
    sorted(
        RESTRICTED_CATEGORIES,
        key=lambda item: item.value,
    ),
)
def test_verified_adapter_cannot_override_restriction(
    category,
):

    classification = AccountClassification(
        category=category,
        source=ClassificationSource.VERIFIED_ADAPTER,
        hostname="example.com",
    )

    assert classification.is_restricted

    assert not classification.is_automation_candidate


def test_unknown_account_defaults_to_manual():

    classification = AccountClassification(
        category=AccountCategory.UNKNOWN,
        source=ClassificationSource.UNKNOWN,
    )

    assert classification.requires_manual_rotation

    assert not classification.is_automation_candidate

    assert (
        classification.decision
        == AccessDecision.UNKNOWN
    )


def test_unknown_verified_adapter_still_blocked():

    classification = AccountClassification(
        category=AccountCategory.UNKNOWN,
        source=ClassificationSource.VERIFIED_ADAPTER,
        hostname="example.com",
    )

    assert classification.requires_manual_rotation


def test_unverified_general_account_is_manual():

    classification = AccountClassification(
        category=AccountCategory.GENERAL,
        source=ClassificationSource.ACCOUNT_METADATA,
        hostname="example.com",
    )

    assert (
        classification.decision
        == AccessDecision.MANUAL_ONLY
    )


def test_verified_general_account_is_candidate():

    classification = AccountClassification(
        category=AccountCategory.GENERAL,
        source=ClassificationSource.VERIFIED_ADAPTER,
        hostname="example.com",
    )

    assert classification.is_automation_candidate


def test_missing_hostname_prevents_eligibility():

    classification = AccountClassification(
        category=AccountCategory.GENERAL,
        source=ClassificationSource.VERIFIED_ADAPTER,
    )

    assert classification.requires_manual_rotation


def test_user_can_restrict_general_account():

    classification = AccountClassification(
        category=AccountCategory.GENERAL,
        source=ClassificationSource.VERIFIED_ADAPTER,
        hostname="example.com",
        user_restricted=True,
    )

    assert classification.is_restricted

    assert not classification.is_automation_candidate


def test_user_flag_cannot_remove_mandatory_restriction():

    classification = AccountClassification(
        category=AccountCategory.BANKING,
        source=ClassificationSource.DOMAIN_REGISTRY,
        hostname="example.com",
        user_restricted=False,
    )

    assert classification.is_restricted


def test_invalid_category_rejected():

    with pytest.raises(AccountClassificationError):

        AccountClassification(
            category="Banking",
            source=ClassificationSource.UNKNOWN,
        )


def test_invalid_source_rejected():

    with pytest.raises(AccountClassificationError):

        AccountClassification(
            category=AccountCategory.GENERAL,
            source="invalid",
        )


@pytest.mark.parametrize(
    "value",
    [None, 0, 1, "true", "false"],
)
def test_invalid_user_restriction_rejected(value):

    with pytest.raises(AccountClassificationError):

        AccountClassification(
            category=AccountCategory.GENERAL,
            source=ClassificationSource.UNKNOWN,
            user_restricted=value,
        )


@pytest.mark.parametrize(
    "hostname",
    ["", "EXAMPLE.COM", 123, "x" * 254],
)
def test_invalid_classification_hostname(hostname):

    with pytest.raises(AccountClassificationError):

        AccountClassification(
            category=AccountCategory.GENERAL,
            source=ClassificationSource.UNKNOWN,
            hostname=hostname,
        )


def test_classification_is_immutable():

    classification = AccountClassification(
        category=AccountCategory.BANKING,
        source=ClassificationSource.DOMAIN_REGISTRY,
        hostname="example.com",
    )

    with pytest.raises(AttributeError):

        classification.category = AccountCategory.GENERAL
