import pytest

from vaultrotate.security.secure_url import (
    SecureURLError,
    normalize_hostname,
    normalize_origin,
    domain_matches,
)


@pytest.mark.parametrize(
    "hostname, expected",
    [
        ("example.com", "example.com"),
        ("EXAMPLE.COM", "example.com"),
        ("example.com.", "example.com"),
        ("login.example.com", "login.example.com"),
        ("LOGIN.EXAMPLE.COM.", "login.example.com"),
        ("example-bank.com", "example-bank.com"),
        ("account.example.co.uk", "account.example.co.uk"),
    ],
)
def test_hostname_normalization(hostname, expected):

    assert normalize_hostname(hostname) == expected


@pytest.mark.parametrize(
    "hostname",
    [
        "",
        None,
        123,
        "localhost",
        "example..com",
        ".example.com",
        "example.com..",
        "-example.com",
        "example-.com",
        "exam_ple.com",
        "example.com/path",
        "example.com@evil.com",
        "example.com:443",
        "example%2ecom",
        "example.com ",
        "example.\ncom",
        "127.0.0.1",
        "192.168.1.1",
        "10.0.0.1",
        "0.0.0.0",
        "::1",
        "2130706433",
        "0x7f000001",
        "127.1",
        "0177.0.0.1",
        "0x7f.0x00.0x00.0x01",
        "example.local",
        "example.internal",
        "example.onion",
        "example.invalid",
        "example.test",
        "xn--example.com",
        "exämple.com",
        "example\u3002com",
        "example\uff0ecom",
        "a" * 64 + ".com",
    ],
)
def test_invalid_hostname_rejected(hostname):

    with pytest.raises(SecureURLError):

        normalize_hostname(hostname)


@pytest.mark.parametrize(
    "url, expected",
    [
        (
            "https://example.com",
            "https://example.com",
        ),
        (
            "HTTPS://EXAMPLE.COM",
            "https://example.com",
        ),
        (
            "https://example.com:443",
            "https://example.com",
        ),
        (
            "https://example.com.",
            "https://example.com",
        ),
        (
            "https://example.com/account/settings",
            "https://example.com",
        ),
        (
            "https://example.com/login?next=home",
            "https://example.com",
        ),
        (
            "https://example.com/#settings",
            "https://example.com",
        ),
        (
            "https://login.example.com",
            "https://login.example.com",
        ),
    ],
)
def test_origin_normalization(url, expected):

    origin = normalize_origin(url)

    assert origin.origin == expected

    assert origin.scheme == "https"

    assert origin.port == 443


@pytest.mark.parametrize(
    "url",
    [
        "",
        None,
        123,
        "example.com",
        "//example.com",
        "http://example.com",
        "ftp://example.com",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/html,example",
        "https:///example.com",
        "https://",
        "https://user@example.com",
        "https://user:password@example.com",
        "https://example.com@evil.com",
        "https://example.com:80",
        "https://example.com:8443",
        "https://example.com:0",
        "https://example.com:65536",
        "https://example.com:invalid",
        "https://example.com:",
        "https://127.0.0.1",
        "https://[::1]",
        "https://localhost",
        "https://example.local",
        "https://example%2ecom",
        "https://example.com\\@evil.com",
        "https:\\\\example.com",
        " https://example.com",
        "https://example.com ",
        "https://exam\nple.com",
        "https://exam\tple.com",
        "https://example.com/\x00",
        "https://exämple.com",
        "https://xn--example.com",
    ],
)
def test_unsafe_origin_rejected(url):

    with pytest.raises(SecureURLError):

        normalize_origin(url)


@pytest.mark.parametrize(
    "hostname, domain",
    [
        ("example.com", "example.com"),
        ("login.example.com", "example.com"),
        ("secure.login.example.com", "example.com"),
        ("EXAMPLE.COM", "example.com"),
        ("example.com.", "example.com"),
        ("login.example.com.", "example.com."),
    ],
)
def test_domain_matches(hostname, domain):

    assert domain_matches(hostname, domain)


@pytest.mark.parametrize(
    "hostname, domain",
    [
        ("fakeexample.com", "example.com"),
        ("example.com.evil.com", "example.com"),
        ("example.net", "example.com"),
        ("example-bank.com", "example.com"),
        ("example.com", "login.example.com"),
        ("not-example.com", "example.com"),
    ],
)
def test_deceptive_domain_does_not_match(
    hostname,
    domain,
):

    assert not domain_matches(hostname, domain)


def test_invalid_domain_match_rejected():

    with pytest.raises(SecureURLError):

        domain_matches(
            "example.com@evil.com",
            "example.com",
        )


def test_normalized_origin_is_immutable():

    origin = normalize_origin(
        "https://example.com"
    )

    with pytest.raises(AttributeError):

        origin.hostname = "evil.com"
