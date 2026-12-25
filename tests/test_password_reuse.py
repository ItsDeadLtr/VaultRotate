import pytest

from vaultrotate.core.models import Credential
from vaultrotate.security.password_reuse import (
    analyze_password_reuse,
)


def account(name, password):
    return Credential(
        name=name,
        url=f"https://{name.lower()}.example.invalid",
        username="dummy-user",
        password=password,
    )


def test_empty_inventory():
    report = analyze_password_reuse([])

    assert report.total_accounts == 0
    assert report.reused_accounts == 0
    assert report.unique_passwords == 0


def test_single_account():
    report = analyze_password_reuse([
        account("Mail", "DummyPassword123!")
    ])

    assert report.total_accounts == 1
    assert report.reused_accounts == 0


def test_unique_passwords():
    report = analyze_password_reuse([
        account("Mail", "DummyPasswordOne!"),
        account("Gaming", "DummyPasswordTwo!"),
    ])

    assert report.unique_passwords == 2
    assert report.reused_accounts == 0


def test_reused_password():
    report = analyze_password_reuse([
        account("Mail", "SharedDummyPassword!"),
        account("Gaming", "SharedDummyPassword!"),
    ])

    assert report.reused_accounts == 2
    assert report.reused_passwords == 1


def test_multiple_reuse_groups():
    report = analyze_password_reuse([
        account("Mail", "DummyPasswordOne!"),
        account("Gaming", "DummyPasswordOne!"),
        account("Cloud", "DummyPasswordTwo!"),
        account("Store", "DummyPasswordTwo!"),
    ])

    assert report.reused_passwords == 2
    assert report.reused_accounts == 4


def test_group_priority():
    report = analyze_password_reuse([
        account("Mail", "DummyPasswordOne!"),
        account("Gaming", "DummyPasswordOne!"),
        account("Cloud", "DummyPasswordOne!"),
        account("Store", "DummyPasswordTwo!"),
        account("Forum", "DummyPasswordTwo!"),
    ])

    assert report.groups[0].count == 3
    assert report.groups[1].count == 2


def test_case_sensitivity():
    report = analyze_password_reuse([
        account("Mail", "DummyPassword!"),
        account("Gaming", "dummypassword!"),
    ])

    assert report.reused_accounts == 0


def test_whitespace_preserved():
    report = analyze_password_reuse([
        account("Mail", "DummyPassword!"),
        account("Gaming", " DummyPassword! "),
    ])

    assert report.reused_accounts == 0


def test_no_plaintext_in_report():
    password = "SecretDummyReuse123!"

    report = analyze_password_reuse([
        account("Mail", password),
        account("Gaming", password),
    ])

    assert password not in repr(report)


def test_account_identity_preserved():
    first = account("Mail", "SharedDummyPassword!")
    second = account("Gaming", "SharedDummyPassword!")

    report = analyze_password_reuse([
        first,
        second,
    ])

    identifiers = {
        item.id
        for item in report.groups[0].accounts
    }

    assert identifiers == {
        str(first.id),
        str(second.id),
    }


def test_non_reused_accounts():
    report = analyze_password_reuse([
        account("Mail", "SharedDummyPassword!"),
        account("Gaming", "SharedDummyPassword!"),
        account("Cloud", "UniqueDummyPassword!"),
    ])

    assert report.total_accounts == 3
    assert report.reused_accounts == 2
    assert report.non_reused_accounts == 1


def test_duplicate_identifier_rejected():
    credential = account("Mail", "DummyPassword!")

    with pytest.raises(ValueError):
        analyze_password_reuse([
            credential,
            credential,
        ])


def test_unicode_passwords():
    report = analyze_password_reuse([
        account("Mail", "DümmyPassword!"),
        account("Gaming", "DümmyPassword!"),
    ])

    assert report.reused_accounts == 2


def test_fingerprints_use_fresh_key_and_are_not_returned(monkeypatch):
    from vaultrotate.security import password_reuse

    keys = iter((b"A" * 32, b"B" * 32))
    fingerprints = []
    original_hmac = password_reuse.hmac.new

    def make_key(length):
        assert length == 32
        return next(keys)

    def capture_hmac(key, message, digestmod):
        result = original_hmac(key, message, digestmod)
        fingerprints.append(result.digest())
        return result

    monkeypatch.setattr(password_reuse.secrets, "token_bytes", make_key)
    monkeypatch.setattr(password_reuse.hmac, "new", capture_hmac)
    accounts = [account("Mail", "Synthetic shared password"),
                account("Gaming", "Synthetic shared password")]

    first = analyze_password_reuse(accounts)
    second = analyze_password_reuse(accounts)

    assert first == second
    assert fingerprints[0] == fingerprints[1]
    assert fingerprints[2] == fingerprints[3]
    assert fingerprints[0] != fingerprints[2]
    for fingerprint in fingerprints:
        assert fingerprint.hex() not in repr(first)
        assert repr(fingerprint) not in repr(first)
    assert "Synthetic shared password" not in repr(first)
