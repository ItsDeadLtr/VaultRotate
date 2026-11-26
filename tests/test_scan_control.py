import pytest

from vaultrotate.core.models import Credential
from vaultrotate.security.security_analysis import (
    analyze_credentials,
)


class TestCancellation(Exception):
    __test__ = False


def account(name):
    return Credential(
        name=name,
        url="https://example.invalid",
        username=name.lower(),
        password="DummyPassword2026!",
    )


def test_progress_callback():
    updates = []

    analyze_credentials(
        [account("Mail"), account("Gaming")],
        progress_callback=lambda current, total: (
            updates.append((current, total))
        ),
    )

    assert updates == [
        (0, 2),
        (1, 2),
        (2, 2),
    ]


def test_empty_scan_progress():
    updates = []

    analyze_credentials(
        [],
        progress_callback=lambda current, total: (
            updates.append((current, total))
        ),
    )

    assert updates == [(0, 0)]


def test_cancel_before_scan():
    def cancel():
        raise TestCancellation()

    with pytest.raises(TestCancellation):
        analyze_credentials(
            [account("Mail")],
            cancellation_callback=cancel,
        )


def test_cancel_during_scan():
    completed = []

    def progress(current, total):
        completed.append(current)

    def cancel():
        if 1 in completed:
            raise TestCancellation()

    with pytest.raises(TestCancellation):
        analyze_credentials(
            [
                account("Mail"),
                account("Gaming"),
                account("Cloud"),
            ],
            progress_callback=progress,
            cancellation_callback=cancel,
        )

    assert completed == [0, 1]


def test_cancel_before_network_request():
    requests = []
    cancelled = True

    def cancel():
        if cancelled:
            raise TestCancellation()

    def fetch(prefix):
        requests.append(prefix)
        return "A" * 35 + ":0"

    with pytest.raises(TestCancellation):
        analyze_credentials(
            [account("Mail")],
            include_breach=True,
            fetcher=fetch,
            cancellation_callback=cancel,
        )

    assert requests == []


def test_callbacks_preserve_results():
    credentials = [
        account("Mail"),
        account("Gaming"),
    ]

    original = analyze_credentials(credentials)

    updated = analyze_credentials(
        credentials,
        progress_callback=lambda current, total: None,
        cancellation_callback=lambda: None,
    )

    assert original.accounts == updated.accounts
    assert original.reuse_groups == updated.reuse_groups
    assert original.rotation_required == updated.rotation_required
