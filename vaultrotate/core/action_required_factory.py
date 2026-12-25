from vaultrotate.core.action_required_service import (
    ActionRequiredService,
)

from vaultrotate.core.rotation_resumption import (
    RotationResumptionController,
)

from vaultrotate.storage.recovery_journal import (
    RecoveryJournal,
)

from vaultrotate.storage.rotation_repository import (
    RotationRepository,
)

from vaultrotate.storage.intervention_repository import (
    InterventionRepository,
)

from vaultrotate.storage.rotation_version import (
    RotationVersionStore,
)


def create_action_required_service(vault):

    if not vault.is_unlocked:
        raise PermissionError(
            "The vault must be unlocked."
        )

    journal = RecoveryJournal(
        vault,
        vault.path,
    )

    journal.initialize()

    repository = RotationRepository(journal)
    repository.initialize()

    interventions = InterventionRepository(
        journal,
        repository,
    )

    interventions.initialize()

    versions = RotationVersionStore(
        journal,
        repository,
    )

    versions.initialize()

    resumption = RotationResumptionController(
        journal,
        repository,
        interventions,
        versions,
    )

    return ActionRequiredService(
        vault,
        interventions,
        resumption,
    )
