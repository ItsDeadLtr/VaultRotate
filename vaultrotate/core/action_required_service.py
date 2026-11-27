from datetime import datetime, timezone

from vaultrotate.core.action_required import (
    ActionRequiredItem,
    ActionRequiredReport,
)

from vaultrotate.security.account_access_policy import (
    AccountAccessPolicy,
    AccountOperation,
    AccessDenialReason,
)

from vaultrotate.storage.inventory import (
    list_accounts,
)


class ActionRequiredServiceError(RuntimeError):
    pass


class ActionRequiredService:

    def __init__(
        self,
        vault,
        interventions,
        resumption=None,
    ):

        if interventions._journal._vault is not vault:

            raise ActionRequiredServiceError(
                "Action Required vault session mismatch."
            )

        if resumption is not None:

            if resumption._interventions is not interventions:

                raise ActionRequiredServiceError(
                    "Resumption vault session mismatch."
                )

        self._vault = vault

        self._interventions = interventions

        self._resumption = resumption

    @property
    def can_resume(self):

        return (
            self._vault.is_unlocked
            and self._resumption is not None
        )

    def resume(
        self,
        intervention_id,
        *,
        confirmed=False,
    ):

        if not self.can_resume:

            raise ActionRequiredServiceError(
                "Rotation resumption is unavailable."
            )

        if confirmed is not True:

            raise ActionRequiredServiceError(
                "Explicit confirmation is required."
            )

        try:

            return self._resumption.resume(
                intervention_id,
                confirmed=True,
            )

        except Exception:

            raise ActionRequiredServiceError(
                "Unable to resume rotation safely. "
                "Refresh and review the account."
            ) from None

    @staticmethod
    def _evaluate_account(account):

        return AccountAccessPolicy().evaluate(
            account.url,
            AccountOperation.RESUME_ROTATION,
            category=account.category,
            user_restricted=account.manual_only,
        )

    @staticmethod
    def _is_restricted(decision):

        return (
            decision.is_mandatory_restriction
            or decision.reason
            == AccessDenialReason.USER_RESTRICTED
        )

    def load(self):

        with self._vault._session_lock:

            if not self._vault.is_unlocked:

                raise ActionRequiredServiceError(
                    "Vault must be unlocked."
                )

            try:

                accounts = {

                    account.id: account

                    for account in list_accounts(
                        self._vault
                    )

                }

                decisions = {

                    account.id: self._evaluate_account(
                        account
                    )

                    for account in accounts.values()

                }

                interventions = (
                    self._interventions
                    .pending_interventions()
                )

                items = []

                intervention_accounts = set()

                for intervention in interventions:

                    account = accounts.get(
                        intervention.account_id
                    )

                    if account is None:

                        raise ActionRequiredServiceError(
                            "An intervention references "
                            "a missing account."
                        )

                    decision = decisions[account.id]

                    restricted = self._is_restricted(
                        decision
                    )

                    intervention_accounts.add(
                        account.id
                    )

                    items.append(

                        ActionRequiredItem(

                            intervention_id=intervention.id,

                            task_id=intervention.task_id,

                            account_id=account.id,

                            name=account.name,

                            url=account.url,

                            username=account.username,

                            challenge=intervention.challenge_type.value,

                            category=intervention.category.value,

                            stage=intervention.stage.value,

                            disposition=(
                                "Manual rotation only"
                                if not decision.allowed
                                else intervention.disposition.value
                            ),

                            created_at=intervention.created_at,

                            is_two_factor=intervention.is_two_factor,

                            requires_recovery=intervention.requires_recovery,

                            is_restricted=restricted,

                            manual_only=not decision.allowed,

                            restriction_reason=(
                                decision.reason.value
                                if decision.reason is not None
                                else ""
                            ),

                            account_category=decision.category.value,

                        )

                    )

                # Report restricted accounts even when
                # no rotation or intervention exists.

                for account in accounts.values():

                    if account.id in intervention_accounts:

                        continue

                    decision = decisions[account.id]

                    if decision.allowed:

                        continue

                    restricted = self._is_restricted(
                        decision
                    )

                    items.append(

                        ActionRequiredItem(

                            intervention_id=None,

                            task_id=None,

                            account_id=account.id,

                            name=account.name,

                            url=account.url,

                            username=account.username,

                            challenge=(
                                "Account access restriction"
                                if restricted
                                else "Manual rotation required"
                            ),

                            category=(
                                "Restricted Accounts"
                                if restricted
                                else "Manual Rotation Only"
                            ),

                            stage="Not authorized for automation",

                            disposition="Manual rotation only",

                            created_at=(
                                account.created_at
                                or datetime.now(timezone.utc)
                            ),

                            is_two_factor=False,

                            requires_recovery=False,

                            is_restricted=restricted,

                            manual_only=True,

                            restriction_reason=(
                                decision.reason.value
                                if decision.reason is not None
                                else ""
                            ),

                            account_category=decision.category.value,

                        )

                    )

                items.sort(

                    key=lambda item: (

                        not item.requires_recovery,

                        not item.is_restricted,

                        not item.is_two_factor,

                        not item.is_human_verification,

                        item.created_at,

                        item.row_id,

                    )

                )

                if not self._vault.is_unlocked:

                    raise ActionRequiredServiceError(
                        "Vault must be unlocked."
                    )

                return ActionRequiredReport(
                    items=tuple(items)
                )

            except Exception:

                raise ActionRequiredServiceError(
                    "Unable to load account actions."
                ) from None
