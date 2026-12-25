import pytest

from vaultrotate.core.account_classification import (
    AccountCategory,
    AccessDecision,
    ClassificationSource,
    RESTRICTED_CATEGORIES,
)

from vaultrotate.security.secure_url import (
    SecureURLError,
)

from vaultrotate.security.restricted_domains import (
    RESTRICTED_DOMAINS,
    DOMAIN_INDEX,
    RestrictedDomainError,
    find_restricted_domain,
    is_restricted_hostname,
    classify_website,
)


@pytest.mark.parametrize(
    "domain, category",
    sorted(DOMAIN_INDEX.items()),
)
def test_every_registered_domain_is_restricted(
    domain,
    category,
):

    classification = classify_website(
        f"https://{domain}"
    )

    assert classification.category == category

    assert classification.is_mandatory_restricted

    assert classification.requires_manual_rotation

    assert not classification.is_automation_candidate


@pytest.mark.parametrize(
    "domain, category",
    sorted(DOMAIN_INDEX.items()),
)
def test_every_registered_subdomain_is_restricted(
    domain,
    category,
):

    hostname = f"secure.login.{domain}"

    classification = classify_website(
        f"https://{hostname}"
    )

    assert classification.category == category

    assert classification.is_restricted

    assert classification.hostname == hostname


@pytest.mark.parametrize(
    "hostname",
    [
        "CHASE.COM",
        "chase.com.",
        "LOGIN.CHASE.COM.",
        "secure.chase.com",
        "a.b.c.chase.com",
        "accounts.paypal.com",
        "secure.mychart.com",
    ],
)
def test_normalized_restricted_domains(hostname):

    assert is_restricted_hostname(hostname)


@pytest.mark.parametrize(
    "hostname",
    [
        "fakechase.com",
        "chase.com.example.com",
        "paypal.com.example.com",
        "notpaypal.com",
        "not-chase.com",
        "fakeirs.gov.example.com",
        "government.example.com",
    ],
)
def test_deceptive_suffix_does_not_match(hostname):

    assert find_restricted_domain(hostname) is None

    classification = classify_website(
        f"https://{hostname}"
    )

    assert not classification.is_automation_candidate

    assert classification.requires_manual_rotation


@pytest.mark.parametrize(
    "hostname",
    [
        "agency.gov",
        "department.agency.gov",
        "state.example.gov",
        "department.gov.uk",
        "service.gov.au",
        "agency.gov.nz",
        "department.gc.ca",
        "service.gov.in",
        "service.gov.sg",
        "agency.gov.za",
        "department.gov.br",
        "service.gov.cn",
        "department.gouv.fr",
        "agency.gob.mx",
        "department.gob.es",
        "service.go.jp",
        "agency.go.kr",
        "service.gv.at",
        "agency.bund.de",
        "department.admin.ch",
        "agency.europa.eu",
    ],
)
def test_government_namespaces_are_restricted(
    hostname,
):

    match = find_restricted_domain(hostname)

    assert match is not None

    assert match.category == AccountCategory.GOVERNMENT

    assert (
        match.source
        == ClassificationSource.GOVERNMENT_NAMESPACE
    )


@pytest.mark.parametrize(
    "hostname",
    [
        "agency.mil",
        "secure.agency.mil",
        "agency.mil.uk",
        "agency.mil.br",
        "agency.mil.in",
        "department.mod.uk",
    ],
)
def test_military_namespaces_are_restricted(
    hostname,
):

    match = find_restricted_domain(hostname)

    assert match.category == AccountCategory.MILITARY


@pytest.mark.parametrize(
    "domain, category",
    [
        ("irs.gov", AccountCategory.TAX_SERVICES),
        ("ssa.gov", AccountCategory.SOCIAL_SECURITY),
        ("va.gov", AccountCategory.GOVERNMENT_BENEFITS),
        ("studentaid.gov", AccountCategory.EDUCATIONAL_FINANCE),
        ("uscourts.gov", AccountCategory.COURT_SERVICES),
        ("army.mil", AccountCategory.MILITARY),
    ],
)
def test_specific_registry_category_takes_precedence(
    domain,
    category,
):

    match = find_restricted_domain(domain)

    assert match.category == category

    assert (
        match.source
        == ClassificationSource.DOMAIN_REGISTRY
    )


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com",
        "https://unknown-bank.com",
        "https://unknown-credit-union.org",
        "https://unknown-healthcare.com",
        "https://unknown-government-service.com",
        "https://unsupported-service.net",
    ],
)
def test_unknown_website_remains_manual(url):

    classification = classify_website(url)

    assert classification.category == AccountCategory.UNKNOWN

    assert classification.decision == AccessDecision.UNKNOWN

    assert classification.requires_manual_rotation

    assert not classification.is_automation_candidate


@pytest.mark.parametrize(
    "url",
    [
        "",
        None,
        123,
        "http://chase.com",
        "https://chase.com@evil.com",
        "https://evil.com@chase.com",
        "https://chase.com:8443",
        "https://chase%2ecom",
        "https://chase.com\\@evil.com",
        "https://127.0.0.1",
        "https://localhost",
        "https://example.invalid",
        "file:///etc/passwd",
        "javascript:alert(1)",
    ],
)
def test_unsafe_urls_never_authorize_automation(url):

    classification = classify_website(url)

    assert classification.requires_manual_rotation

    assert not classification.is_automation_candidate


def test_user_can_restrict_unknown_domain():

    classification = classify_website(
        "https://example.com",
        user_restricted=True,
    )

    assert classification.is_restricted

    assert (
        classification.source
        == ClassificationSource.USER_RESTRICTION
    )

    assert classification.requires_manual_rotation


def test_user_cannot_override_mandatory_domain():

    classification = classify_website(
        "https://chase.com",
        user_restricted=False,
    )

    assert classification.is_mandatory_restricted

    assert classification.is_restricted


def test_invalid_url_with_user_restriction():

    classification = classify_website(
        "invalid-url",
        user_restricted=True,
    )

    assert classification.is_restricted

    assert classification.requires_manual_rotation


@pytest.mark.parametrize(
    "value",
    [None, 0, 1, "true", "false"],
)
def test_invalid_user_restriction_rejected(value):

    with pytest.raises(RestrictedDomainError):

        classify_website(
            "https://example.com",
            user_restricted=value,
        )


@pytest.mark.parametrize(
    "hostname",
    [
        "",
        None,
        "localhost",
        "chase.com@evil.com",
        "127.0.0.1",
        "example..com",
    ],
)
def test_invalid_hostname_rejected(hostname):

    with pytest.raises(SecureURLError):

        find_restricted_domain(hostname)


def test_domain_index_is_immutable():

    with pytest.raises(TypeError):

        DOMAIN_INDEX["chase.com"] = AccountCategory.GENERAL


def test_registry_is_immutable():

    with pytest.raises(TypeError):

        RESTRICTED_DOMAINS[
            AccountCategory.BANKING
        ] = frozenset()


def test_registry_categories_are_restricted():

    assert all(
        category in RESTRICTED_CATEGORIES
        for category in RESTRICTED_DOMAINS
    )


def test_registry_contains_no_duplicate_domains():

    domains = [
        domain
        for group in RESTRICTED_DOMAINS.values()
        for domain in group
    ]

    assert len(domains) == len(set(domains))


def test_matched_parent_domain_is_preserved():

    match = find_restricted_domain(
        "secure.login.chase.com"
    )

    assert match.hostname == "secure.login.chase.com"

    assert match.matched_domain == "chase.com"

    assert match.category == AccountCategory.BANKING


def test_match_is_immutable():

    match = find_restricted_domain("chase.com")

    with pytest.raises(AttributeError):

        match.category = AccountCategory.GENERAL


def test_classification_does_not_use_url_path():

    classification = classify_website(
        "https://example.com/chase.com"
    )

    assert classification.category == AccountCategory.UNKNOWN

    assert classification.requires_manual_rotation


def test_classification_does_not_use_query_string():

    classification = classify_website(
        "https://example.com/?redirect=chase.com"
    )

    assert classification.category == AccountCategory.UNKNOWN

    assert classification.requires_manual_rotation
