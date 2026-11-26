from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from uuid import uuid4


class AuthenticationChallengeError(ValueError):
    pass


class ChallengeType(str, Enum):

    TOTP = "Authenticator app"
    SMS = "SMS verification"
    EMAIL = "Email verification"
    PUSH = "Mobile push approval"
    BACKUP_CODE = "Backup authentication code"
    SECURITY_KEY = "Hardware security key"
    PASSKEY = "Passkey"
    CAPTCHA = "CAPTCHA"
    SECURITY_QUESTION = "Security question"
    INVALID_CREDENTIALS = "Incorrect credentials"
    ACCOUNT_LOCKED = "Account locked"
    RATE_LIMITED = "Rate limited"
    UNSUPPORTED_WEBSITE = "Unsupported website"
    UNKNOWN = "Unknown challenge"


class ChallengeCategory(str, Enum):

    TWO_FACTOR = "2FA Required"
    AUTHENTICATION = "Authentication Required"
    HUMAN_VERIFICATION = "Human Verification"
    LOGIN_FAILED = "Login Failed"
    ACCOUNT_RESTRICTED = "Account Restricted"
    RETRY_LATER = "Retry Later"
    MANUAL_ROTATION = "Manual Rotation"
    MANUAL_REVIEW = "Manual Review"


class ChallengeStage(str, Enum):

    LOGIN = "During login"

    PRE_CHANGE = "Before password change"

    CHANGE_SUBMISSION = "During password change"

    POST_CHANGE = "After password change"

    VERIFICATION = "During password verification"

    UNKNOWN = "Unknown stage"


class RotationMode(str, Enum):

    ATTENDED = "Attended"
    UNATTENDED = "Unattended"


class InterventionStatus(str, Enum):

    PENDING = "Awaiting intervention"
    RESOLVED = "Resolved"
    DISMISSED = "Dismissed"


class ChallengeDisposition(str, Enum):

    PAUSE = "Pause for user"
    DEFER = "Defer account"
    RECOVERY = "Recovery required"


TWO_FACTOR_TYPES = frozenset({
    ChallengeType.TOTP,
    ChallengeType.SMS,
    ChallengeType.EMAIL,
    ChallengeType.PUSH,
    ChallengeType.BACKUP_CODE,
    ChallengeType.SECURITY_KEY,
})


RECOVERY_STAGES = frozenset({
    ChallengeStage.CHANGE_SUBMISSION,
    ChallengeStage.POST_CHANGE,
    ChallengeStage.VERIFICATION,
    ChallengeStage.UNKNOWN,
})


CATEGORY_MAP = {
    ChallengeType.PASSKEY:
        ChallengeCategory.AUTHENTICATION,

    ChallengeType.SECURITY_QUESTION:
        ChallengeCategory.AUTHENTICATION,

    ChallengeType.CAPTCHA:
        ChallengeCategory.HUMAN_VERIFICATION,

    ChallengeType.INVALID_CREDENTIALS:
        ChallengeCategory.LOGIN_FAILED,

    ChallengeType.ACCOUNT_LOCKED:
        ChallengeCategory.ACCOUNT_RESTRICTED,

    ChallengeType.RATE_LIMITED:
        ChallengeCategory.RETRY_LATER,

    ChallengeType.UNSUPPORTED_WEBSITE:
        ChallengeCategory.MANUAL_ROTATION,

    ChallengeType.UNKNOWN:
        ChallengeCategory.MANUAL_REVIEW,
}


def classify_challenge(challenge_type):

    if not isinstance(challenge_type, ChallengeType):
        raise AuthenticationChallengeError(
            "Invalid authentication challenge type."
        )

    if challenge_type in TWO_FACTOR_TYPES:
        return ChallengeCategory.TWO_FACTOR

    return CATEGORY_MAP[challenge_type]


def determine_disposition(
    challenge_type,
    stage,
    mode,
    *,
    website_change_uncertain=False,
):

    classify_challenge(challenge_type)

    if not isinstance(stage, ChallengeStage):
        raise AuthenticationChallengeError(
            "Invalid challenge stage."
        )

    if not isinstance(mode, RotationMode):
        raise AuthenticationChallengeError(
            "Invalid rotation mode."
        )

    if type(website_change_uncertain) is not bool:
        raise AuthenticationChallengeError(
            "Invalid website change indicator."
        )

    if (
        website_change_uncertain
        or stage in RECOVERY_STAGES
    ):
        return ChallengeDisposition.RECOVERY

    if challenge_type in {
        ChallengeType.INVALID_CREDENTIALS,
        ChallengeType.ACCOUNT_LOCKED,
        ChallengeType.RATE_LIMITED,
        ChallengeType.UNSUPPORTED_WEBSITE,
        ChallengeType.UNKNOWN,
    }:
        return ChallengeDisposition.DEFER

    if mode == RotationMode.UNATTENDED:
        return ChallengeDisposition.DEFER

    return ChallengeDisposition.PAUSE


def validate_identifier(value):

    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > 256
    ):
        raise AuthenticationChallengeError(
            "Invalid intervention identifier."
        )

    return value


@dataclass(frozen=True)
class AuthenticationIntervention:

    id: str
    task_id: str
    account_id: str

    challenge_type: ChallengeType
    category: ChallengeCategory
    stage: ChallengeStage
    mode: RotationMode

    disposition: ChallengeDisposition
    status: InterventionStatus

    created_at: datetime
    updated_at: datetime

    @property
    def is_two_factor(self):
        return (
            self.category
            == ChallengeCategory.TWO_FACTOR
        )

    @property
    def requires_recovery(self):
        return (
            self.disposition
            == ChallengeDisposition.RECOVERY
        )

    @property
    def is_deferred(self):
        return (
            self.disposition
            == ChallengeDisposition.DEFER
        )

    @property
    def is_pending(self):
        return (
            self.status
            == InterventionStatus.PENDING
        )

    @property
    def can_continue_batch(self):
        return (
            self.mode == RotationMode.UNATTENDED
            and self.disposition
            == ChallengeDisposition.DEFER
        )


def create_intervention(
    task_id,
    account_id,
    challenge_type,
    stage,
    mode,
    *,
    website_change_uncertain=False,
):

    validate_identifier(task_id)
    validate_identifier(account_id)

    category = classify_challenge(
        challenge_type
    )

    disposition = determine_disposition(
        challenge_type,
        stage,
        mode,
        website_change_uncertain=(
            website_change_uncertain
        ),
    )

    now = datetime.now(timezone.utc)

    return AuthenticationIntervention(
        id=str(uuid4()),
        task_id=task_id,
        account_id=account_id,
        challenge_type=challenge_type,
        category=category,
        stage=stage,
        mode=mode,
        disposition=disposition,
        status=InterventionStatus.PENDING,
        created_at=now,
        updated_at=now,
    )
