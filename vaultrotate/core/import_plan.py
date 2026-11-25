from dataclasses import dataclass
from collections import Counter

from vaultrotate.core.import_policy import ImportDecision


@dataclass(frozen=True)
class PlannedAccount:
    row_number: int
    name: str
    decision: ImportDecision


@dataclass(frozen=True)
class ImportPlan:
    accounts: tuple[PlannedAccount, ...]

    @property
    def total(self):
        return len(self.accounts)

    @property
    def counts(self):
        return Counter(
            account.decision
            for account in self.accounts
        )

    @property
    def eligible(self):
        return tuple(
            account
            for account in self.accounts
            if account.decision == ImportDecision.NEW
        )

    @property
    def needs_review(self):
        return tuple(
            account
            for account in self.accounts
            if account.decision in {
                ImportDecision.CONFLICT,
                ImportDecision.INVALID,
            }
        )

    @property
    def can_proceed(self):
        return (
            bool(self.eligible)
            and not self.needs_review
        )
