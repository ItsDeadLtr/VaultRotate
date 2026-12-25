from contextlib import ExitStack, contextmanager

import pytest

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

def defer_owned(
    controller,
    versions,
    task_id,
    challenge,
    stage,
    mode,
):

    from vaultrotate.core.protected_rotation import (
        ProtectedRotation,
    )

    protected = ProtectedRotation(
        controller._journal,
        controller._repository,
        versions,
    )

    with owned_rotation(
        protected,
        task_id,
        bind=True,
    ) as (lease, _claim, claims):

        intervention = controller.defer(
            task_id,
            challenge,
            stage,
            mode,
            lease=lease,
        )

        assert claims.inspect() is None

        return intervention


class TestRotationOwner:
    """Test-scoped, genuine execution ownership; claims are never forged."""

    def __init__(self, stack):
        self._stack = stack
        self.lease = None

    def start(self, protected, task_id):
        assert self.lease is None, "Rotation already started in this test."
        self.lease, _, _ = self._stack.enter_context(
            owned_rotation(protected, task_id)
        )
        return self.lease

    def close(self):
        self._stack.close()


@pytest.fixture
def rotation_owner():
    with ExitStack() as stack:
        yield TestRotationOwner(stack)
