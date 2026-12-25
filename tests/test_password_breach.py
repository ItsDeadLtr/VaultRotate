import pytest

from vaultrotate.security.password_breach import (
    BreachStatus,
    password_hash_parts,
    parse_range,
    check_password,
    fetch_range,
)


DUMMY_PASSWORD = "DummyBreachPassword2026!"


def test_known_hash():
    prefix, suffix = password_hash_parts("password")

    assert prefix == "5BAA6"

    assert suffix == (
        "1E4C9B93F3F0682250B6CF8331B7EE68FD8"
    )


def test_hash_lengths():
    prefix, suffix = password_hash_parts(
        DUMMY_PASSWORD
    )

    assert len(prefix) == 5
    assert len(suffix) == 35


def test_compromised_password():
    _, suffix = password_hash_parts(DUMMY_PASSWORD)

    report = check_password(
        DUMMY_PASSWORD,
        fetcher=lambda prefix: f"{suffix}:150",
    )

    assert report.status == BreachStatus.COMPROMISED
    assert report.occurrences == 150
    assert report.needs_rotation


def test_password_not_found():
    response = "A" * 35 + ":12"

    report = check_password(
        DUMMY_PASSWORD,
        fetcher=lambda prefix: response,
    )

    assert report.status == BreachStatus.NOT_FOUND
    assert report.occurrences == 0


def test_zero_count_padding():
    _, suffix = password_hash_parts(DUMMY_PASSWORD)

    report = check_password(
        DUMMY_PASSWORD,
        fetcher=lambda prefix: f"{suffix}:0",
    )

    assert report.status == BreachStatus.NOT_FOUND


def test_only_prefix_transmitted():
    received = []

    def mock_fetch(prefix):
        received.append(prefix)
        return "A" * 35 + ":1"

    check_password(
        DUMMY_PASSWORD,
        fetcher=mock_fetch,
    )

    expected, _ = password_hash_parts(DUMMY_PASSWORD)

    assert received == [expected]
    assert len(received[0]) == 5


def test_network_failure():
    def unavailable(prefix):
        raise TimeoutError("Network timeout")

    report = check_password(
        DUMMY_PASSWORD,
        fetcher=unavailable,
    )

    assert report.status == BreachStatus.UNKNOWN
    assert report.occurrences is None


def test_malformed_response():
    report = check_password(
        DUMMY_PASSWORD,
        fetcher=lambda prefix: "Invalid response",
    )

    assert report.status == BreachStatus.UNKNOWN


def test_empty_response():
    report = check_password(
        DUMMY_PASSWORD,
        fetcher=lambda prefix: "",
    )

    assert report.status == BreachStatus.UNKNOWN


def test_case_insensitive_suffix():
    _, suffix = password_hash_parts(DUMMY_PASSWORD)

    response = f"{suffix.lower()}:42"

    assert parse_range(response, suffix) == 42


def test_duplicate_response_entry():
    _, suffix = password_hash_parts(DUMMY_PASSWORD)

    with pytest.raises(ValueError):
        parse_range(
            f"{suffix}:1\n{suffix}:2",
            suffix,
        )


def test_invalid_prefix():
    with pytest.raises(ValueError):
        fetch_range("INVALID")


def test_invalid_password_type():
    with pytest.raises(TypeError):
        password_hash_parts(None)


def test_sensitive_report_representation():
    _, suffix = password_hash_parts(DUMMY_PASSWORD)

    report = check_password(
        DUMMY_PASSWORD,
        fetcher=lambda prefix: f"{suffix}:25",
    )

    assert DUMMY_PASSWORD not in repr(report)
    assert suffix not in repr(report)


def test_unicode_password():
    password = "DümmyPässword!"

    _, suffix = password_hash_parts(password)

    report = check_password(
        password,
        fetcher=lambda prefix: f"{suffix}:3",
    )

    assert report.status == BreachStatus.COMPROMISED


def test_range_request_sends_prefix_only(monkeypatch):
    from vaultrotate.security import password_breach

    requests = []

    class Response:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, size):
            return b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:1"

    class Opener:
        def open(self, request, timeout):
            requests.append(request)
            return Response()

    def build(handler):
        assert isinstance(handler, password_breach.NoRedirectHandler)
        return Opener()

    monkeypatch.setattr(password_breach, "build_opener", build)
    check_password(DUMMY_PASSWORD)

    prefix, suffix = password_hash_parts(DUMMY_PASSWORD)
    assert len(requests) == 1
    request = requests[0]
    assert request.full_url == password_breach.API_URL + prefix
    assert request.get_method() == "GET"
    assert request.data is None
    assert request.get_header("Add-padding") == "true"
    assert suffix not in request.full_url
    assert DUMMY_PASSWORD not in request.full_url
