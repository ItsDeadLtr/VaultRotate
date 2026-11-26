import pytest

from vaultrotate.core.models import Credential
from vaultrotate.storage.vault import Vault
from vaultrotate.storage.credentials import CredentialStore

from vaultrotate.security.password_breach import (
    password_hash_parts,
    BreachStatus,
)

from vaultrotate.security.security_analysis import (
    analyze_credentials,
    analyze_vault,
)


STRONG_PASSWORD = "K7!vQ2#xR9@mL4$zT8&nW6"


def account(name, password):
    return Credential(
        name=name,
        url=f"https://{name.lower()}.example.invalid",
        username="dummy-user",
        password=password,
    )


def test_empty_report():
    report = analyze_credentials([])

    assert report.total_accounts == 0
    assert report.rotation_required == 0
    assert report.healthy_accounts == 0


def test_weak_password_detection():
    report = analyze_credentials([
        account("Mail", "password"),
    ])

    assert report.weak_accounts == 1
    assert report.rotation_required == 1


def test_reused_password_detection():
    report = analyze_credentials([
        account("Mail", STRONG_PASSWORD),
        account("Gaming", STRONG_PASSWORD),
    ])

    assert report.reused_accounts == 2
    assert report.reuse_groups == 1
    assert report.rotation_required == 2


def test_breach_disabled_by_default():
    def forbidden_fetch(prefix):
        pytest.fail("Unexpected network request.")

    report = analyze_credentials(
        [account("Mail", STRONG_PASSWORD)],
        fetcher=forbidden_fetch,
    )

    assert not report.breach_scan_enabled
    assert report.breach_checked == 0
    assert report.breach_unknown == 1


def test_compromised_password_detection():
    _, suffix = password_hash_parts(STRONG_PASSWORD)

    report = analyze_credentials(
        [account("Mail", STRONG_PASSWORD)],
        include_breach=True,
        fetcher=lambda prefix: f"{suffix}:100",
    )

    assert report.compromised_accounts == 1
    assert report.rotation_required == 1


def test_healthy_account():
    report = analyze_credentials(
        [account("Mail", STRONG_PASSWORD)],
        include_breach=True,
        fetcher=lambda prefix: "A" * 35 + ":0",
    )

    assert report.healthy_accounts == 1
    assert report.rotation_required == 0


def test_unchecked_not_healthy():
    report = analyze_credentials([
        account("Mail", STRONG_PASSWORD),
    ])

    assert report.healthy_accounts == 0
    assert report.breach_unknown == 1


def test_network_failure():
    def unavailable(prefix):
        raise TimeoutError()

    report = analyze_credentials(
        [account("Mail", STRONG_PASSWORD)],
        include_breach=True,
        fetcher=unavailable,
    )

    assert report.breach_unknown == 1
    assert report.healthy_accounts == 0

    assert (
        report.accounts[0].breach.status
        == BreachStatus.UNKNOWN
    )


def test_overlapping_security_issues():
    _, suffix = password_hash_parts("password")

    report = analyze_credentials(
        [
            account("Mail", "password"),
            account("Gaming", "password"),
        ],
        include_breach=True,
        fetcher=lambda prefix: f"{suffix}:500",
    )

    assert report.weak_accounts == 2
    assert report.reused_accounts == 2
    assert report.compromised_accounts == 2

    assert report.rotation_required == 2


def test_password_not_exposed():
    report = analyze_credentials([
        account("Mail", STRONG_PASSWORD),
    ])

    assert STRONG_PASSWORD not in repr(report)


def test_long_password_unknown():
    report = analyze_credentials([
        account("Mail", "x" * 100),
    ])

    assert report.strength_unknown == 1
    assert report.weak_accounts == 0
    assert report.healthy_accounts == 0


def test_scan_timestamp():
    report = analyze_credentials([])

    assert report.scanned_at.tzinfo is not None


def test_analyze_encrypted_vault(tmp_path):
    vault = Vault(tmp_path / "vault.db")

    vault.create(
        "Dummy-Security-Master-Password!"
    )

    CredentialStore(vault).add(
        account("Mail", "password")
    )

    report = analyze_vault(vault)

    assert report.total_accounts == 1
    assert report.weak_accounts == 1


def test_locked_vault(tmp_path):
    vault = Vault(tmp_path / "vault.db")

    vault.create(
        "Dummy-Security-Master-Password!"
    )

    vault.lock()

    with pytest.raises(PermissionError):
        analyze_vault(vault)
