from vaultrotate.core.import_plan import (
    ImportPlan,
    PlannedAccount,
)

from vaultrotate.core.import_policy import ImportDecision


def account(row, decision):
    return PlannedAccount(
        row_number=row,
        name=f"Dummy Account {row}",
        decision=decision,
    )


def test_empty_plan():
    plan = ImportPlan(())

    assert plan.total == 0
    assert not plan.can_proceed


def test_new_accounts():
    plan = ImportPlan((
        account(1, ImportDecision.NEW),
        account(2, ImportDecision.NEW),
    ))

    assert plan.total == 2
    assert len(plan.eligible) == 2
    assert plan.can_proceed


def test_duplicate_accounts():
    plan = ImportPlan((
        account(1, ImportDecision.NEW),
        account(2, ImportDecision.DUPLICATE),
    ))

    assert len(plan.eligible) == 1
    assert plan.can_proceed


def test_conflict_blocks_import():
    plan = ImportPlan((
        account(1, ImportDecision.NEW),
        account(2, ImportDecision.CONFLICT),
    ))

    assert not plan.can_proceed
    assert len(plan.needs_review) == 1


def test_invalid_record_blocks_import():
    plan = ImportPlan((
        account(1, ImportDecision.NEW),
        account(2, ImportDecision.INVALID),
    ))

    assert not plan.can_proceed


def test_only_duplicates():
    plan = ImportPlan((
        account(1, ImportDecision.DUPLICATE),
    ))

    assert not plan.can_proceed


def test_decision_counts():
    plan = ImportPlan((
        account(1, ImportDecision.NEW),
        account(2, ImportDecision.NEW),
        account(3, ImportDecision.CONFLICT),
    ))

    assert plan.counts[ImportDecision.NEW] == 2
    assert plan.counts[ImportDecision.CONFLICT] == 1
