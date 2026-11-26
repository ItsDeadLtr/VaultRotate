from dataclasses import dataclass
from enum import Enum

from vaultrotate.security.risk_scoring import (
    assess_account,
    RiskLevel,
)
from vaultrotate.security.password_breach import (
    BreachStatus,
)


class RemediationAction(str, Enum):
    ROTATE = "Change password"
    CHECK_BREACH = "Check breach status"
    REVIEW = "Review password"
    NONE = "No immediate action"


@dataclass(frozen=True)
class RemediationRecommendation:
    account_id: str
    name: str
    url: str
    username: str
    risk_score: int
    risk_level: RiskLevel
    action: RemediationAction
    reasons: tuple[str, ...]
    steps: tuple[str, ...]
    assessment_incomplete: bool


def recommend_action(account):
    risk = assess_account(account)

    steps = []

    if account.compromised:
        steps.append(
            "Replace the compromised password immediately."
        )

    if account.reused:
        steps.append(
            "Use a different password for every account."
        )

    if account.weak:
        steps.append(
            "Replace the weak password with a generated password."
        )

    if account.needs_rotation:
        action = RemediationAction.ROTATE

        steps.extend([
            "Generate a strong, unique password.",
            "Change the password on the official website.",
            "Verify that the new password works.",
            "Update the encrypted vault record.",
            "Enable multi-factor authentication if available.",
        ])

    elif account.strength.analysis_limited:
        action = RemediationAction.REVIEW

        steps.append(
            "Manually review password strength."
        )

    elif (
        account.breach is None
        or account.breach.status == BreachStatus.UNKNOWN
    ):
        action = RemediationAction.CHECK_BREACH

        steps.append(
            "Run an optional online breach scan."
        )

    elif risk.score > 0:
        action = RemediationAction.REVIEW

        steps.append(
            "Consider generating a stronger password."
        )

    else:
        action = RemediationAction.NONE

        steps.append(
            "Continue using a unique password."
        )

    return RemediationRecommendation(
        account_id=account.id,
        name=account.name,
        url=account.url,
        username=account.username,
        risk_score=risk.score,
        risk_level=risk.level,
        action=action,
        reasons=risk.reasons,
        steps=tuple(steps),
        assessment_incomplete=risk.assessment_incomplete,
    )


def build_remediation_plan(accounts):
    recommendations = [
        recommend_action(account)
        for account in accounts
    ]

    priority = {
        RemediationAction.ROTATE: 0,
        RemediationAction.REVIEW: 1,
        RemediationAction.CHECK_BREACH: 2,
        RemediationAction.NONE: 3,
    }

    recommendations.sort(
        key=lambda item: (
            priority[item.action],
            -item.risk_score,
            item.name.casefold(),
            item.account_id,
        )
    )

    return tuple(recommendations)
