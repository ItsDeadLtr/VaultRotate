import pytest

from vaultrotate.core.models import Credential

from vaultrotate.security.security_analysis import (
    analyze_credentials,
)

from vaultrotate.security.password_breach import (
    password_hash_parts,
)

from vaultrotate.security.risk_scoring import (
    RiskLevel,
    classify_risk,
    assess_account,
    rank_accounts,
)


STRONG_PASSWORD = "K7!vQ2#xR9@mL4$zT8&nW6"


def account(name, password):
    return Credential(
        name=name,
        url=f"https://{name.lower()}.example.invalid",
        username="dummy-user",
        password=password,
    )


@pytest.mark.parametrize(
    "score,expected",
    [
        (100, RiskLevel.CRITICAL),
        (80, RiskLevel.CRITICAL),
        (79, RiskLevel.HIGH),
        (50, RiskLevel.HIGH),
        (49, RiskLevel.MEDIUM),
        (25, RiskLevel.MEDIUM),
        (24, RiskLevel.LOW),
        (1, RiskLevel.LOW),
        (0, RiskLevel.NONE),
    ],
)
def test_risk_boundaries(score, expected):
    assert classify_risk(score) == expected


@pytest.mark.parametrize("score", [-1, 101])
def test_invalid_risk_score(score):
    with pytest.raises(ValueError):
        classify_risk(score)


def test_weak_password_risk():
    report = analyze_credentials([
        account("Mail", "password"),
    ])

    risk = assess_account(report.accounts[0])

    assert risk.level == RiskLevel.MEDIUM
    assert risk.requires_action


def test_reused_password_risk():
    report = analyze_credentials([
        account("Mail", STRONG_PASSWORD),
        account("Gaming", STRONG_PASSWORD),
    ])

    risk = assess_account(report.accounts[0])

    assert risk.level == RiskLevel.HIGH
    assert risk.requires_action


def test_compromised_password_risk():
    _, suffix = password_hash_parts(STRONG_PASSWORD)

    report = analyze_credentials(
        [account("Mail", STRONG_PASSWORD)],
        include_breach=True,
        fetcher=lambda prefix: f"{suffix}:100",
    )

    risk = assess_account(report.accounts[0])

    assert risk.level == RiskLevel.CRITICAL
    assert risk.requires_action


def test_maximum_score():
    _, suffix = password_hash_parts("password")

    report = analyze_credentials(
        [
            account("Mail", "password"),
            account("Gaming", "password"),
        ],
        include_breach=True,
        fetcher=lambda prefix: f"{suffix}:100",
    )

    risk = assess_account(report.accounts[0])

    assert risk.score == 100


def test_unchecked_breach_status():
    report = analyze_credentials([
        account("Mail", STRONG_PASSWORD),
    ])

    risk = assess_account(report.accounts[0])

    assert risk.assessment_incomplete
    assert "Breach status unchecked" in risk.reasons


def test_no_detected_risk():
    report = analyze_credentials(
        [account("Mail", STRONG_PASSWORD)],
        include_breach=True,
        fetcher=lambda prefix: "A" * 35 + ":0",
    )

    risk = assess_account(report.accounts[0])

    assert risk.level == RiskLevel.NONE
    assert not risk.assessment_incomplete
    assert not risk.requires_action


def test_unchecked_strength():
    report = analyze_credentials([
        account("Mail", "x" * 100),
    ])

    risk = assess_account(report.accounts[0])

    assert risk.assessment_incomplete
    assert "Password strength unchecked" in risk.reasons


def test_risk_ranking():
    report = analyze_credentials([
        account("Cloud", STRONG_PASSWORD),
        account("Mail", "password"),
        account("Gaming", "password"),
    ])

    ranked = rank_accounts(report.accounts)

    scores = [
        risk.score
        for risk in ranked
    ]

    assert scores == sorted(scores, reverse=True)


def test_empty_ranking():
    assert rank_accounts([]) == ()


def test_password_not_exposed():
    report = analyze_credentials([
        account("Mail", STRONG_PASSWORD),
    ])

    risk = assess_account(report.accounts[0])

    assert STRONG_PASSWORD not in repr(risk)
