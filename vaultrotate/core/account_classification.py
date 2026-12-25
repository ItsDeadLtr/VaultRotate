from dataclasses import dataclass
from enum import Enum


class AccountCategory(str, Enum):

    UNKNOWN = "Unknown"

    GENERAL = "General account"

    SOCIAL_MEDIA = "Social media"

    GAMING = "Gaming"

    ENTERTAINMENT = "Entertainment"

    SHOPPING = "Shopping"

    TECHNOLOGY = "Technology"

    DEVELOPMENT = "Software development"

    EMAIL = "Email"

    BANKING = "Banking"

    CREDIT_UNION = "Credit union"

    CREDIT_CARD = "Credit card"

    FINANCIAL_SERVICES = "Financial services"

    INVESTMENT = "Investment"

    CRYPTOCURRENCY = "Cryptocurrency"

    PAYMENT_PROCESSOR = "Payment processor"

    RETIREMENT = "Retirement and pension"

    GOVERNMENT = "Government"

    TAX_SERVICES = "Tax services"

    SOCIAL_SECURITY = "Social Security"

    GOVERNMENT_BENEFITS = "Government benefits"

    MILITARY = "Military and defense"

    HEALTHCARE = "Healthcare"

    MEDICAL_RECORDS = "Medical records"

    HEALTH_INSURANCE = "Health insurance"

    LIFE_INSURANCE = "Life insurance"

    INSURANCE = "Insurance"

    LEGAL = "Legal services"

    COURT_SERVICES = "Court services"

    IDENTITY_VERIFICATION = "Identity verification"

    PASSWORD_MANAGER = "Password manager"

    EDUCATIONAL_FINANCE = "Educational financial services"

    CRITICAL_INFRASTRUCTURE = "Critical infrastructure"


RESTRICTED_CATEGORIES = frozenset({

    AccountCategory.BANKING,

    AccountCategory.CREDIT_UNION,

    AccountCategory.CREDIT_CARD,

    AccountCategory.FINANCIAL_SERVICES,

    AccountCategory.INVESTMENT,

    AccountCategory.CRYPTOCURRENCY,

    AccountCategory.PAYMENT_PROCESSOR,

    AccountCategory.RETIREMENT,

    AccountCategory.GOVERNMENT,

    AccountCategory.TAX_SERVICES,

    AccountCategory.SOCIAL_SECURITY,

    AccountCategory.GOVERNMENT_BENEFITS,

    AccountCategory.MILITARY,

    AccountCategory.HEALTHCARE,

    AccountCategory.MEDICAL_RECORDS,

    AccountCategory.HEALTH_INSURANCE,

    AccountCategory.LIFE_INSURANCE,

    AccountCategory.INSURANCE,

    AccountCategory.LEGAL,

    AccountCategory.COURT_SERVICES,

    AccountCategory.IDENTITY_VERIFICATION,

    AccountCategory.PASSWORD_MANAGER,

    AccountCategory.EDUCATIONAL_FINANCE,

    AccountCategory.CRITICAL_INFRASTRUCTURE,

})


class AccessDecision(str, Enum):

    RESTRICTED = "Restricted account"

    UNKNOWN = "Unknown account"

    MANUAL_ONLY = "Manual rotation only"

    ELIGIBLE = "Eligible for further validation"


class ClassificationSource(str, Enum):

    UNKNOWN = "Unknown"

    DOMAIN_REGISTRY = "Restricted domain registry"

    GOVERNMENT_NAMESPACE = "Government namespace"

    ACCOUNT_METADATA = "Account metadata"

    USER_RESTRICTION = "User-defined restriction"

    VERIFIED_ADAPTER = "Verified adapter registry"


class AccountClassificationError(RuntimeError):
    pass


@dataclass(frozen=True)
class AccountClassification:

    category: AccountCategory

    source: ClassificationSource

    hostname: str | None = None

    user_restricted: bool = False

    def __post_init__(self):

        if not isinstance(
            self.category,
            AccountCategory,
        ):

            raise AccountClassificationError(
                "Invalid account category."
            )

        if not isinstance(
            self.source,
            ClassificationSource,
        ):

            raise AccountClassificationError(
                "Invalid classification source."
            )

        if type(self.user_restricted) is not bool:

            raise AccountClassificationError(
                "Invalid account restriction."
            )

        if self.hostname is not None:

            if (
                not isinstance(self.hostname, str)
                or not self.hostname
                or self.hostname != self.hostname.lower()
                or len(self.hostname) > 253
            ):

                raise AccountClassificationError(
                    "Invalid classification hostname."
                )

    @property
    def is_mandatory_restricted(self):

        return self.category in RESTRICTED_CATEGORIES

    @property
    def is_restricted(self):

        return (
            self.is_mandatory_restricted
            or self.user_restricted
        )

    @property
    def decision(self):

        if self.is_restricted:

            return AccessDecision.RESTRICTED

        if self.category == AccountCategory.UNKNOWN:

            return AccessDecision.UNKNOWN

        if (
            self.source
            != ClassificationSource.VERIFIED_ADAPTER
            or self.hostname is None
        ):

            return AccessDecision.MANUAL_ONLY

        return AccessDecision.ELIGIBLE

    @property
    def is_automation_candidate(self):

        return (
            self.decision
            == AccessDecision.ELIGIBLE
        )

    @property
    def requires_manual_rotation(self):

        return not self.is_automation_candidate
