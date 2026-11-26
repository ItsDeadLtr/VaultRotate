from vaultrotate.core.models import Credential

from vaultrotate.security.security_analysis import (
    analyze_credentials,
)

from vaultrotate.security.password_breach import (
    password_hash_parts,
)

from vaultrotate.security.remediation import (
    RemediationAction,
    recommend_action,
    build_remediation_plan,
)


STRONG_PASSWORD = "K7!vQ2#xR9@mL4$zT8&nW6"


def account(name, password):
    return Credential(
        name=name,
        url=f"https://{name.lower()}.example.invalid",
        username="dummy-user",
        password=password,
    )


def test_weak_password_recommendation():
    report = analyze_credentials([
        account("Mail", "password"),
    ])

    result = recommend_action(report.accounts[0])

    assert result.action == RemediationAction.ROTATE


def test_reused_password_recommendation():
    report = analyze_credentials([
        account("Mail", STRONG_PASSWORD),
        account("Gaming", STRONG_PASSWORD),
    ])

    result = recommend_action(report.accounts[0])

    assert result.action == RemediationAction.ROTATE


def test_compromised_password_recommendation():
    _, suffix = password_hash_parts(STRONG_PASSWORD)

    report = analyze_credentials(
        [account("Mail", STRONG_PASSWORD)],
        include_breach=True,
        fetcher=lambda prefix: f"{suffix}:100",
    )

    result = recommend_action(report.accounts[0])

    assert result.action == RemediationAction.ROTATE
    assert result.risk_score >= 80


def test_unchecked_breach_recommendation():
    report = analyze_credentials([
        account("Mail", STRONG_PASSWORD),
    ])

    result = recommend_action(report.accounts[0])

    assert result.action == RemediationAction.CHECK_BREACH
    assert result.assessment_incomplete


def test_long_password_review():
    report = analyze_credentials([
        account("Mail", "x" * 100),
    ])

    result = recommend_action(report.accounts[0])

    assert result.action == RemediationAction.REVIEW


def test_no_immediate_action():
    report = analyze_credentials(
        [account("Mail", STRONG_PASSWORD)],
        include_breach=True,
        fetcher=lambda prefix: "A" * 35 + ":0",
    )

    result = recommend_action(report.accounts[0])

    assert result.action == RemediationAction.NONE


def test_prioritized_plan():
    report = analyze_credentials([
        account("Cloud", STRONG_PASSWORD),
        account("Mail", "password"),
        account("Gaming", "password"),
    ])

    plan = build_remediation_plan(report.accounts)

    assert plan[0].action == RemediationAction.ROTATE
    assert plan[1].action == RemediationAction.ROTATE
    assert plan[2].action == RemediationAction.CHECK_BREACH


def test_empty_plan():
    assert build_remediation_plan([]) == ()


def test_account_identity_preserved():
    credential = account("Mail", "password")

    report = analyze_credentials([credential])

    result = recommend_action(report.accounts[0])

    assert result.account_id == str(credential.id)
    assert result.name == credential.name
    assert result.url == credential.url


def test_password_not_exposed():
    report = analyze_credentials([
        account("Mail", STRONG_PASSWORD),
    ])

    result = recommend_action(report.accounts[0])

    assert STRONG_PASSWORD not in repr(result)


def test_rotation_includes_verification():
    report = analyze_credentials([
        account("Mail", "password"),
    ])

    result = recommend_action(report.accounts[0])

    assert (
        "Verify that the new password works."
        in result.steps
    )


def test_rotation_recommends_mfa():
    report = analyze_credentials([
        account("Mail", "password"),
    ])

    result = recommend_action(report.accounts[0])

    assert (
        "Enable multi-factor authentication if available."
        in result.steps
    )
