from dataclasses import dataclass
from datetime import datetime
from enum import Enum

from vaultrotate.core.authentication_challenge import (
    ChallengeCategory,
    ChallengeDisposition,
    ChallengeStage,
)


class ActionRequiredFilter(str, Enum):

    ALL = "All actions"

    TWO_FACTOR = "2FA Required"

    HUMAN_VERIFICATION = "Human Verification Required"

    RECOVERY = "Recovery Required"

    OTHER = "Other Actions"

    RESTRICTED = "Restricted Accounts"

    MANUAL_ONLY = "Manual Rotation Only"


@dataclass(frozen=True)
class ActionRequiredItem:

    intervention_id: str | None
    task_id: str | None
    account_id: str

    name: str
    url: str
    username: str

    challenge: str
    category: str
    stage: str
    disposition: str

    created_at: datetime

    is_two_factor: bool
    requires_recovery: bool

    is_restricted: bool = False

    manual_only: bool = False

    restriction_reason: str = ""

    account_category: str = ""

    @property
    def row_id(self):

        if self.intervention_id is not None:

            return (
                f"intervention:{self.intervention_id}"
            )

        return f"account:{self.account_id}"

    @property
    def is_human_verification(self):

        return (
            self.category
            == ChallengeCategory.HUMAN_VERIFICATION.value
        )

    @property
    def can_resume(self):

        return (
            self.intervention_id is not None
            and self.task_id is not None
            and not self.is_restricted
            and not self.manual_only
            and not self.requires_recovery
            and self.disposition
            == ChallengeDisposition.DEFER.value
            and self.stage in {
                ChallengeStage.LOGIN.value,
                ChallengeStage.PRE_CHANGE.value,
            }
        )

    @property
    def searchable_text(self):

        return " ".join((
            self.name,
            self.url,
            self.username,
            self.challenge,
            self.category,
            self.stage,
            self.disposition,
            self.restriction_reason,
            self.account_category,
        )).casefold()


@dataclass(frozen=True)
class ActionRequiredReport:

    items: tuple[ActionRequiredItem, ...]

    @property
    def total(self):

        return len(self.items)

    @property
    def two_factor_count(self):

        return sum(
            item.is_two_factor
            for item in self.items
        )

    @property
    def human_verification_count(self):

        return sum(
            item.is_human_verification
            for item in self.items
        )

    @property
    def recovery_count(self):

        return sum(
            item.requires_recovery
            for item in self.items
        )

    @property
    def restricted_count(self):

        return len({
            item.account_id
            for item in self.items
            if item.is_restricted
        })

    @property
    def manual_only_count(self):

        return len({
            item.account_id
            for item in self.items
            if item.manual_only
            and not item.is_restricted
        })

    @property
    def other_count(self):

        return sum(
            not item.is_two_factor
            and not item.is_human_verification
            and not item.requires_recovery
            and not item.is_restricted
            and not item.manual_only
            for item in self.items
        )

    def filtered(
        self,
        category=ActionRequiredFilter.ALL,
        search="",
    ):

        if not isinstance(
            category,
            ActionRequiredFilter,
        ):

            raise ValueError(
                "Invalid action filter."
            )

        if not isinstance(search, str):

            raise ValueError(
                "Invalid search query."
            )

        query = search.strip().casefold()

        results = []

        for item in self.items:

            if (
                category == ActionRequiredFilter.TWO_FACTOR
                and not item.is_two_factor
            ):
                continue

            if (
                category
                == ActionRequiredFilter.HUMAN_VERIFICATION
                and not item.is_human_verification
            ):
                continue

            if (
                category == ActionRequiredFilter.RECOVERY
                and not item.requires_recovery
            ):
                continue

            if (
                category == ActionRequiredFilter.RESTRICTED
                and not item.is_restricted
            ):
                continue

            if (
                category == ActionRequiredFilter.MANUAL_ONLY
                and (
                    not item.manual_only
                    or item.is_restricted
                )
            ):
                continue

            if (
                category == ActionRequiredFilter.OTHER
                and (
                    item.is_two_factor
                    or item.is_human_verification
                    or item.requires_recovery
                    or item.is_restricted
                    or item.manual_only
                )
            ):
                continue

            if query and query not in item.searchable_text:

                continue

            results.append(item)

        return tuple(results)
