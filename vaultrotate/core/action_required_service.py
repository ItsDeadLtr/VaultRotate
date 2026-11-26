from vaultrotate.core.action_required import (
    ActionRequiredItem,
    ActionRequiredReport,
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
    ):

        if interventions._journal._vault is not vault:

            raise ActionRequiredServiceError(
                "Action Required vault session mismatch."
            )

        self._vault = vault
        self._interventions = interventions

    def load(self):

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

            interventions = (
                self._interventions
                .pending_interventions()
            )

            items = []

            for intervention in interventions:

                account = accounts.get(
                    intervention.account_id
                )

                if account is None:

                    raise ActionRequiredServiceError(
                        "An intervention references "
                        "a missing account."
                    )

                items.append(
                    ActionRequiredItem(
                        intervention_id=intervention.id,
                        task_id=intervention.task_id,
                        account_id=intervention.account_id,
                        name=account.name,
                        url=account.url,
                        username=account.username,
                        challenge=(
                            intervention
                            .challenge_type.value
                        ),
                        category=(
                            intervention.category.value
                        ),
                        stage=(
                            intervention.stage.value
                        ),
                        disposition=(
                            intervention
                            .disposition.value
                        ),
                        created_at=(
                            intervention.created_at
                        ),
                        is_two_factor=(
                            intervention.is_two_factor
                        ),
                        requires_recovery=(
                            intervention.requires_recovery
                        ),
                    )
                )

            items.sort(
                key=lambda item: (
                    not item.requires_recovery,
                    not item.is_two_factor,
                    item.created_at,
                    item.intervention_id,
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
                "Unable to load authentication actions."
            ) from None
