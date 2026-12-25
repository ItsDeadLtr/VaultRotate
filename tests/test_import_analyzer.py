from vaultrotate.core.models import Credential
from vaultrotate.core.csv_parser import ParsedRow
from vaultrotate.core.import_analyzer import analyze_import
from vaultrotate.core.import_policy import ImportDecision


def credential(
    password="DummyPassword123!",
    username="dummy-user",
    url="https://example.invalid",
):
    return Credential(
        name="Dummy Account",
        url=url,
        username=username,
        password=password,
    )


def test_new_account():
    plan = analyze_import(
        [ParsedRow(2, credential())],
        [],
    )

    assert plan.accounts[0].decision == ImportDecision.NEW
    assert plan.can_proceed


def test_existing_duplicate():
    plan = analyze_import(
        [ParsedRow(2, credential())],
        [credential()],
    )

    assert plan.accounts[0].decision == ImportDecision.DUPLICATE


def test_existing_conflict():
    plan = analyze_import(
        [ParsedRow(2, credential("NewDummyPassword!"))],
        [credential("OldDummyPassword!")],
    )

    assert plan.accounts[0].decision == ImportDecision.CONFLICT
    assert not plan.can_proceed


def test_duplicate_csv_records():
    plan = analyze_import(
        [
            ParsedRow(2, credential()),
            ParsedRow(3, credential()),
        ],
        [],
    )

    assert plan.accounts[0].decision == ImportDecision.NEW
    assert plan.accounts[1].decision == ImportDecision.DUPLICATE


def test_conflicting_csv_records():
    plan = analyze_import(
        [
            ParsedRow(2, credential("DummyPasswordOne!")),
            ParsedRow(3, credential("DummyPasswordTwo!")),
        ],
        [],
    )

    assert all(
        item.decision == ImportDecision.CONFLICT
        for item in plan.accounts
    )

    assert not plan.can_proceed


def test_different_usernames():
    plan = analyze_import(
        [ParsedRow(2, credential(username="another-user"))],
        [credential()],
    )

    assert plan.accounts[0].decision == ImportDecision.NEW


def test_different_websites():
    plan = analyze_import(
        [
            ParsedRow(
                2,
                credential(url="https://another.invalid"),
            )
        ],
        [credential()],
    )

    assert plan.accounts[0].decision == ImportDecision.NEW


def test_invalid_record():
    plan = analyze_import(
        [ParsedRow(2, None, "Invalid URL")],
        [],
    )

    assert plan.accounts[0].decision == ImportDecision.INVALID


def test_multiple_existing_passwords():
    plan = analyze_import(
        [ParsedRow(2, credential())],
        [
            credential(),
            credential("DifferentDummyPassword!"),
        ],
    )

    assert plan.accounts[0].decision == ImportDecision.CONFLICT


def test_plan_does_not_expose_password():
    plan = analyze_import(
        [ParsedRow(2, credential("SecretDummyPassword!"))],
        [],
    )

    assert "SecretDummyPassword!" not in repr(plan)
