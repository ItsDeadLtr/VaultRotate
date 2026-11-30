from contextlib import contextmanager

from vaultrotate.storage.execution_claim import (
    ExecutionClaimStore,
)

from vaultrotate.storage.rotation_lock import (
    rotation_execution_lock,
)


@contextmanager
def owned_rotation(
    protected,
    task_id,
    *,
    bind=False,
):

    journal = protected._journal

    repository = protected._repository

    versions = protected._versions

    claims = ExecutionClaimStore(
        journal,
        repository,
        versions,
    )

    with rotation_execution_lock(
        journal._path,
        vault=journal._vault,
    ) as lease:

        if bind:

            versions.bind(task_id)

        claims.initialize(lease)

        claim = claims.acquire(
            lease,
            task_id,
        )

        yield lease, claim, claims
