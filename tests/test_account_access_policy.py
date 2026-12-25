import pytest

from vaultrotate.core.account_classification import (
    AccountCategory,
    RESTRICTED_CATEGORIES,
)

from vaultrotate.security.restricted_domains import (
    DOMAIN_INDEX,
)

from vaultrotate.security.account_access_policy import (
    AccountAccessPolicy,
    AccountAccessPolicyError,
    AccountOperation,
    AccessDenialReason,
    APPROVED_AUTOMATION_ORIGINS,
)


@pytest.fixture
def policy():

    return AccountAccessPolicy()


@pytest.mark.parametrize(
    "operation",
    list(AccountOperation),
)
@pytest.mark.parametrize(
    "category",
    sorted(
        RESTRICTED_CATEGORIES,
        key=lambda item: item.value,
    ),
)
def test_restricted_category_blocks_every_operation(
    policy,
    operation,
    category,
):

    decision = policy.evaluate(
        "https://example.com",
        operation,
        category=category,
    )

    assert decision.allowed is False

    assert decision.requires_manual_rotation

    assert decision.is_mandatory_restriction

    assert (
        decision.reason
        == AccessDenialReason.RESTRICTED_CATEGORY
    )


@pytest.mark.parametrize(
    "operation",
    list(AccountOperation),
)
@pytest.mark.parametrize(
    "domain",
    sorted(DOMAIN_INDEX),
)
def test_restricted_domain_blocks_every_operation(
    policy,
    operation,
    domain,
):

    decision = policy.evaluate(
        f"https://{domain}",
        operation,
        category=AccountCategory.GENERAL,
    )

    assert decision.allowed is False

    assert decision.is_mandatory_restriction

    assert (
        decision.reason
        == AccessDenialReason.RESTRICTED_DOMAIN
    )


@pytest.mark.parametrize(
    "operation",
    list(AccountOperation),
)
def test_unknown_account_denied(
    policy,
    operation,
):

    decision = policy.evaluate(
        "https://example.com",
        operation,
    )

    assert not decision.allowed

    assert (
        decision.reason
        == AccessDenialReason.UNKNOWN_CATEGORY
    )


@pytest.mark.parametrize(
    "operation",
    list(AccountOperation),
)
def test_unsupported_account_denied(
    policy,
    operation,
):

    decision = policy.evaluate(
        "https://example.com",
        operation,
        category=AccountCategory.GENERAL,
    )

    assert not decision.allowed

    assert (
        decision.reason
        == AccessDenialReason.UNSUPPORTED_WEBSITE
    )


@pytest.mark.parametrize(
    "operation",
    list(AccountOperation),
)
def test_user_restriction_blocks_every_operation(
    policy,
    operation,
):

    decision = policy.evaluate(
        "https://example.com",
        operation,
        category=AccountCategory.GENERAL,
        user_restricted=True,
    )

    assert not decision.allowed

    assert (
        decision.reason
        == AccessDenialReason.USER_RESTRICTED
    )


@pytest.mark.parametrize(
    "url",
    [
        None,
        "",
        123,
        "example.com",
        "http://example.com",
        "https://example.com:8443",
        "https://chase.com@evil.com",
        "https://evil.com@chase.com",
        "https://127.0.0.1",
        "https://localhost",
        "https://example.local",
        "https://exämple.com",
        "https://xn--example.com",
        "file:///etc/passwd",
        "javascript:alert(1)",
    ],
)
def test_invalid_url_is_denied(policy, url):

    decision = policy.evaluate(
        url,
        AccountOperation.AUTHENTICATE,
        category=AccountCategory.GENERAL,
    )

    assert not decision.allowed

    assert (
        decision.reason
        == AccessDenialReason.INVALID_URL
    )


@pytest.mark.parametrize(
    "hostname",
    [
        "agency.gov",
        "agency.mil",
        "agency.gov.uk",
        "agency.gov.au",
        "department.gc.ca",
        "agency.gouv.fr",
        "department.go.jp",
    ],
)
def test_government_namespaces_blocked(
    policy,
    hostname,
):

    decision = policy.evaluate(
        f"https://{hostname}",
        AccountOperation.AUTHENTICATE,
        category=AccountCategory.GENERAL,
    )

    assert not decision.allowed

    assert decision.is_mandatory_restriction


@pytest.mark.parametrize(
    "category",
    [
        None,
        "General account",
        "Banking",
        True,
        123,
    ],
)
def test_invalid_category_fails_closed(
    policy,
    category,
):

    decision = policy.evaluate(
        "https://example.com",
        AccountOperation.AUTHENTICATE,
        category=category,
    )

    assert not decision.allowed

    assert (
        decision.reason
        == AccessDenialReason.INVALID_METADATA
    )


@pytest.mark.parametrize(
    "flag",
    [
        None,
        0,
        1,
        "false",
        "true",
    ],
)
def test_invalid_user_flag_fails_closed(
    policy,
    flag,
):

    decision = policy.evaluate(
        "https://example.com",
        AccountOperation.AUTHENTICATE,
        user_restricted=flag,
    )

    assert not decision.allowed

    assert (
        decision.reason
        == AccessDenialReason.INVALID_METADATA
    )


@pytest.mark.parametrize(
    "operation",
    [
        None,
        "authenticate",
        "change_password",
        True,
        123,
    ],
)
def test_invalid_operation_rejected(
    policy,
    operation,
):

    with pytest.raises(AccountAccessPolicyError):

        policy.evaluate(
            "https://example.com",
            operation,
        )


def test_general_category_cannot_override_bank(
    policy,
):

    decision = policy.evaluate(
        "https://chase.com",
        AccountOperation.CHANGE_PASSWORD,
        category=AccountCategory.GENERAL,
        user_restricted=False,
    )

    assert not decision.allowed

    assert decision.category == AccountCategory.BANKING

    assert decision.is_mandatory_restriction


def test_subdomain_is_restricted(policy):

    decision = policy.evaluate(
        "https://secure.login.chase.com",
        AccountOperation.AUTHENTICATE,
        category=AccountCategory.SHOPPING,
    )

    assert not decision.allowed

    assert decision.category == AccountCategory.BANKING


def test_domain_restriction_precedes_user_flag(
    policy,
):

    decision = policy.evaluate(
        "https://chase.com",
        AccountOperation.AUTHENTICATE,
        user_restricted=True,
    )

    assert (
        decision.reason
        == AccessDenialReason.RESTRICTED_DOMAIN
    )


def test_category_restriction_precedes_invalid_url(
    policy,
):

    decision = policy.evaluate(
        "invalid",
        AccountOperation.AUTHENTICATE,
        category=AccountCategory.BANKING,
    )

    assert (
        decision.reason
        == AccessDenialReason.RESTRICTED_CATEGORY
    )


def test_unsupported_domain_remains_blocked(
    policy,
):

    decision = policy.evaluate(
        "https://chase.com.example.com",
        AccountOperation.AUTHENTICATE,
        category=AccountCategory.GENERAL,
    )

    assert not decision.allowed

    assert (
        decision.reason
        == AccessDenialReason.UNSUPPORTED_WEBSITE
    )


def test_normalized_origin_preserved(policy):

    decision = policy.evaluate(
        "https://LOGIN.CHASE.COM.:443/settings",
        AccountOperation.AUTHENTICATE,
    )

    assert decision.hostname == "login.chase.com"

    assert (
        decision.origin
        == "https://login.chase.com"
    )


def test_require_allowed_rejects_restricted_domain(
    policy,
):

    with pytest.raises(
        AccountAccessPolicyError,
        match="Mandatory restricted domain",
    ):

        policy.require_allowed(
            "https://chase.com",
            AccountOperation.CHANGE_PASSWORD,
        )


def test_require_allowed_rejects_unknown_domain(
    policy,
):

    with pytest.raises(AccountAccessPolicyError):

        policy.require_allowed(
            "https://example.com",
            AccountOperation.AUTHENTICATE,
        )


def test_require_allowed_rejects_unsupported_domain(
    policy,
):

    with pytest.raises(AccountAccessPolicyError):

        policy.require_allowed(
            "https://example.com",
            AccountOperation.AUTHENTICATE,
            category=AccountCategory.GENERAL,
        )


def test_approved_origin_registry_is_empty():

    assert len(APPROVED_AUTOMATION_ORIGINS) == 0


def test_approved_origin_registry_is_immutable():

    with pytest.raises(TypeError):

        APPROVED_AUTOMATION_ORIGINS[
            "https://example.com"
        ] = AccountCategory.GENERAL


def test_decision_is_immutable(policy):

    decision = policy.evaluate(
        "https://chase.com",
        AccountOperation.AUTHENTICATE,
    )

    with pytest.raises(AttributeError):

        decision.allowed = True


def test_policy_error_does_not_expose_url(policy):

    with pytest.raises(
        AccountAccessPolicyError
    ) as error:

        policy.require_allowed(
            "https://dummy-user:dummy-password@example.com",
            AccountOperation.AUTHENTICATE,
        )

    assert "dummy-user" not in str(error.value)

    assert "dummy-password" not in str(error.value)


@pytest.mark.parametrize(
    "operation",
    list(AccountOperation),
)
def test_no_production_automation_enabled(
    policy,
    operation,
):

    for category in AccountCategory:

        decision = policy.evaluate(
            "https://example.com",
            operation,
            category=category,
        )

        assert not decision.allowed
