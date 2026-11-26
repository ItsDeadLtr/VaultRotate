from dataclasses import dataclass
from enum import Enum

from zxcvbn import zxcvbn


class PasswordStrength(str, Enum):
    VERY_WEAK = "Very Weak"
    WEAK = "Weak"
    FAIR = "Fair"
    STRONG = "Strong"
    VERY_STRONG = "Very Strong"


STRENGTH_LEVELS = {
    0: PasswordStrength.VERY_WEAK,
    1: PasswordStrength.WEAK,
    2: PasswordStrength.FAIR,
    3: PasswordStrength.STRONG,
    4: PasswordStrength.VERY_STRONG,
}


@dataclass(frozen=True)
class StrengthReport:
    score: int
    strength: PasswordStrength
    length: int
    warning: str
    suggestions: tuple[str, ...]
    needs_rotation: bool
    analysis_limited: bool = False


def analyze_password(
    password: str,
    user_inputs=(),
) -> StrengthReport:

    if not isinstance(password, str):
        raise TypeError("Password must be a string.")

    if not password:
        return StrengthReport(
            score=0,
            strength=PasswordStrength.VERY_WEAK,
            length=0,
            warning="Password is empty.",
            suggestions=("Generate a new password.",),
            needs_rotation=True,
        )

    if len(password) > 72:
        return StrengthReport(
            score=0,
            strength=PasswordStrength.VERY_WEAK,
            length=len(password),
            warning="Password exceeds the analyzer limit.",
            suggestions=("Review this password manually.",),
            needs_rotation=False,
            analysis_limited=True,
        )

    inputs = [
        str(value)
        for value in user_inputs
        if value
    ]

    result = zxcvbn(
        password,
        user_inputs=inputs,
    )

    score = int(result["score"])

    feedback = result.get("feedback", {})

    return StrengthReport(
        score=score,
        strength=STRENGTH_LEVELS[score],
        length=len(password),
        warning=feedback.get("warning") or "",
        suggestions=tuple(
            feedback.get("suggestions") or ()
        ),
        needs_rotation=score < 3,
    )
