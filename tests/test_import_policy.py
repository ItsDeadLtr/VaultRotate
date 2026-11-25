from vaultrotate.core.import_policy import (
    ImportDecision,
    classify_record,
    requires_review,
)


def test_new_account():
    assert classify_record(
        valid=True,
        exists=False,
    ) == ImportDecision.NEW


def test_duplicate_account():
    assert classify_record(
        valid=True,
        exists=True,
        same_password=True,
    ) == ImportDecision.DUPLICATE


def test_conflicting_account():
    assert classify_record(
        valid=True,
        exists=True,
        same_password=False,
    ) == ImportDecision.CONFLICT


def test_invalid_account():
    assert classify_record(
        valid=False,
        exists=False,
    ) == ImportDecision.INVALID


def test_conflict_requires_review():
    assert requires_review(ImportDecision.CONFLICT)


def test_invalid_requires_review():
    assert requires_review(ImportDecision.INVALID)


def test_duplicate_does_not_require_review():
    assert not requires_review(ImportDecision.DUPLICATE)


def test_new_does_not_require_review():
    assert not requires_review(ImportDecision.NEW)
