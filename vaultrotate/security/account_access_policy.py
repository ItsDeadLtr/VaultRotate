from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType

from vaultrotate.core.account_classification import (
    AccountCategory,
    RESTRICTED_CATEGORIES,
)

from vaultrotate.security.secure_url import (
    SecureURLError,
    normalize_origin,
)

from vaultrotate.security.restricted_domains import (
    find_restricted_domain,
)


class AccountAccessPolicyError(RuntimeError):
    pass


class AccessDenialReason(str, Enum):

    INVALID_URL = "Invalid or unsupported website URL"

    RESTRICTED_DOMAIN = "Mandatory restricted domain"

    RESTRICTED_CATEGORY = "Mandatory restricted category"

    USER_RESTRICTED = "User-defined account restriction"

    UNKNOWN_CATEGORY = "Unknown account category"

    UNSUPPORTED_WEBSITE = "Unsupported website"

    AUTOMATION_DISABLED = "Automation is not enabled"

    INVALID_METADATA = "Invalid account metadata"


class AccountOperation(str, Enum):

    NAVIGATE = "Website navigation"

    AUTHENTICATE = "Account authentication"

    AUTOFILL = "Credential autofill"

    CHANGE_PASSWORD = "Password change"

    RESET_PASSWORD = "Password reset"

    VERIFY_PASSWORD = "Password verification"

    HANDLE_CHALLENGE = "Authentication challenge"

    RESUME_ROTATION = "Resume rotation"


# Intentionally empty.
#
# No production browser adapters have been
# implemented and security-reviewed yet.
#
# Registry entries must be introduced through
# reviewed application updates, not user settings.

APPROVED_AUTOMATION_ORIGINS = MappingProxyType({})


@dataclass(frozen=True)
class AccountAccessDecision:

    allowed: bool

    operation: AccountOperation

    category: AccountCategory

    hostname: str | None = None

    origin: str | None = None

    reason: AccessDenialReason | None = None

    @property
    def requires_manual_rotation(self):

        return not self.allowed

    @property
    def is_mandatory_restriction(self):

        return self.reason in {
            AccessDenialReason.RESTRICTED_DOMAIN,
            AccessDenialReason.RESTRICTED_CATEGORY,
        }


class AccountAccessPolicy:

    def evaluate(
        self,
        url,
        operation,
        *,
        category=AccountCategory.UNKNOWN,
        user_restricted=False,
    ):

        if not isinstance(operation, AccountOperation):

            raise AccountAccessPolicyError(
                "Invalid account operation."
            )

        def deny(
            reason,
            classified_category=AccountCategory.UNKNOWN,
            normalized=None,
        ):

            return AccountAccessDecision(
                allowed=False,
                operation=operation,
                category=classified_category,
                hostname=(
                    normalized.hostname
                    if normalized is not None
                    else None
                ),
                origin=(
                    normalized.origin
                    if normalized is not None
                    else None
                ),
                reason=reason,
            )

        if (
            not isinstance(category, AccountCategory)
            or type(user_restricted) is not bool
        ):

            return deny(
                AccessDenialReason.INVALID_METADATA
            )

        if category in RESTRICTED_CATEGORIES:

            return deny(
                AccessDenialReason.RESTRICTED_CATEGORY,
                category,
            )

        try:

            normalized = normalize_origin(url)

        except SecureURLError:

            return deny(
                AccessDenialReason.INVALID_URL,
                category,
            )

        restricted = find_restricted_domain(
            normalized.hostname
        )

        if restricted is not None:

            return deny(
                AccessDenialReason.RESTRICTED_DOMAIN,
                restricted.category,
                normalized,
            )

        if user_restricted:

            return deny(
                AccessDenialReason.USER_RESTRICTED,
                category,
                normalized,
            )

        if category == AccountCategory.UNKNOWN:

            return deny(
                AccessDenialReason.UNKNOWN_CATEGORY,
                category,
                normalized,
            )

        if normalized.origin not in (
            APPROVED_AUTOMATION_ORIGINS
        ):

            return deny(
                AccessDenialReason.UNSUPPORTED_WEBSITE,
                category,
                normalized,
            )

        # Global fail-closed behavior.
        #
        # Even a registry entry cannot enable
        # automation during this development phase.

        return deny(
            AccessDenialReason.AUTOMATION_DISABLED,
            category,
            normalized,
        )

    def require_allowed(
        self,
        url,
        operation,
        *,
        category=AccountCategory.UNKNOWN,
        user_restricted=False,
    ):

        decision = self.evaluate(
            url,
            operation,
            category=category,
            user_restricted=user_restricted,
        )

        if not decision.allowed:

            raise AccountAccessPolicyError(
                decision.reason.value
            )

        return decision
