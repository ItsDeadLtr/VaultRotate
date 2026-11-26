from dataclasses import dataclass
from enum import Enum

from vaultrotate.security.password_breach import BreachStatus


class RiskLevel(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    NONE = "No detected risk"


@dataclass(frozen=True)
class RiskReport:
    account_id: str
    score: int
    level: RiskLevel
    reasons: tuple[str, ...]
    assessment_incomplete: bool

    @property
    def requires_action(self):
        return self.score >= 25


def classify_risk(score: int) -> RiskLevel:
    if not 0 <= score <= 100:
        raise ValueError("Risk score must be between 0 and 100.")

    if score >= 80:
        return RiskLevel.CRITICAL

    if score >= 50:
        return RiskLevel.HIGH

    if score >= 25:
        return RiskLevel.MEDIUM

    if score > 0:
        return RiskLevel.LOW

    return RiskLevel.NONE


def assess_account(account) -> RiskReport:
    score = 0
    reasons = []

    if account.compromised:
        score += 80
        reasons.append("Known compromised password")

    if account.reused:
        score += 50
        reasons.append("Password reused across accounts")

    if not account.strength.analysis_limited:

        strength_weights = {
            0: 40,
            1: 35,
            2: 25,
            3: 10,
            4: 0,
        }

        score += strength_weights[
            account.strength.score
        ]

        if account.strength.score < 3:
            reasons.append("Weak password")

        elif account.strength.score == 3:
            reasons.append("Password strength can improve")

    else:
        reasons.append("Password strength unchecked")

    breach_unchecked = (
        account.breach is None
        or account.breach.status == BreachStatus.UNKNOWN
    )

    if breach_unchecked:
        reasons.append("Breach status unchecked")

    incomplete = (
        account.strength.analysis_limited
        or breach_unchecked
    )

    score = min(score, 100)

    return RiskReport(
        account_id=account.id,
        score=score,
        level=classify_risk(score),
        reasons=tuple(reasons),
        assessment_incomplete=incomplete,
    )


def rank_accounts(accounts):
    reports = [
        assess_account(account)
        for account in accounts
    ]

    reports.sort(
        key=lambda report: (
            -report.score,
            not report.assessment_incomplete,
            report.account_id,
        )
    )

    return tuple(reports)
