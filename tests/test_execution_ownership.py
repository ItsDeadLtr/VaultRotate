from lock_platform_helpers import make_lock_permissions_unsafe

import os

import pytest

from vaultrotate.storage.vault import Vault

from vaultrotate.storage.rotation_lock import (
    RotationLockError,
    RotationLockBusyError,
    RotationExecutionLease,
    rotation_execution_lock,
    get_rotation_lock_path,
    ownership_cancellation_callback,
)


MASTER = "Dummy-Master-Password!2026"


@pytest.fixture
def vault(tmp_path):

    instance = Vault(tmp_path / "vault.db")

    instance.create(MASTER)

    yield instance

    instance.lock()


def test_session_bound_lease(vault):

    with rotation_execution_lock(
        vault.path,
        vault=vault,
    ) as lease:

        assert lease.active

        lease.require_owner(
            vault.path,
            vault=vault,
        )


def test_execution_identifier_exists(vault):

    with rotation_execution_lock(
        vault.path,
        vault=vault,
    ) as lease:

        assert isinstance(
            lease.execution_id,
            str,
        )

        assert len(lease.execution_id) == 64

        int(lease.execution_id, 16)


def test_execution_identifiers_are_unique(vault):

    with rotation_execution_lock(
        vault.path,
        vault=vault,
    ) as first:

        first_id = first.execution_id

    with rotation_execution_lock(
        vault.path,
        vault=vault,
    ) as second:

        assert second.execution_id != first_id


def test_locked_vault_cannot_acquire_lease(vault):

    vault.lock()

    with pytest.raises(RotationLockError):

        with rotation_execution_lock(
            vault.path,
            vault=vault,
        ):
            pass


def test_lock_invalidates_lease(vault):

    with rotation_execution_lock(
        vault.path,
        vault=vault,
    ) as lease:

        vault.lock()

        assert not lease.active

        with pytest.raises(RotationLockError):

            lease.require_owner(vault.path)


def test_unlock_does_not_restore_old_lease(vault):

    with rotation_execution_lock(
        vault.path,
        vault=vault,
    ) as lease:

        vault.lock()

        assert vault.unlock(MASTER)

        assert not lease.active


def test_failed_unlock_invalidates_lease(vault):

    with rotation_execution_lock(
        vault.path,
        vault=vault,
    ) as lease:

        assert not vault.unlock(
            "Incorrect-Dummy-Password!2026"
        )

        assert not lease.active


def test_invalidated_owner_retains_os_lock(vault):

    with rotation_execution_lock(
        vault.path,
        vault=vault,
    ):

        vault.lock()

        with pytest.raises(RotationLockBusyError):

            with rotation_execution_lock(vault.path):
                pass


def test_new_session_can_acquire_new_lease(vault):

    with rotation_execution_lock(
        vault.path,
        vault=vault,
    ) as first:

        vault.lock()

    assert vault.unlock(MASTER)

    with rotation_execution_lock(
        vault.path,
        vault=vault,
    ) as second:

        assert second.active

        assert not first.active


def test_same_database_different_session_rejected(vault):

    other = Vault(vault.path)

    assert other.unlock(MASTER)

    try:

        with rotation_execution_lock(
            vault.path,
            vault=vault,
        ) as lease:

            with pytest.raises(RotationLockError):

                lease.require_owner(
                    vault.path,
                    vault=other,
                )

    finally:

        other.lock()


def test_unbound_lease_cannot_authorize_session(vault):

    with rotation_execution_lock(
        vault.path,
    ) as lease:

        with pytest.raises(RotationLockError):

            with rotation_execution_lock(
                vault.path,
                vault=vault,
                lease=lease,
            ):
                pass


def test_valid_nested_session_lease(vault):

    with rotation_execution_lock(
        vault.path,
        vault=vault,
    ) as outer:

        with rotation_execution_lock(
            vault.path,
            vault=vault,
            lease=outer,
        ) as inner:

            assert inner is outer


def test_expired_nested_session_lease(vault):

    with rotation_execution_lock(
        vault.path,
        vault=vault,
    ) as outer:

        vault.lock()

        assert vault.unlock(MASTER)

        with pytest.raises(RotationLockError):

            with rotation_execution_lock(
                vault.path,
                vault=vault,
                lease=outer,
            ):
                pass


def test_manually_constructed_lease_rejected(vault):

    lock_path = get_rotation_lock_path(vault.path)

    fd = os.open(
        lock_path,
        os.O_RDWR | os.O_CREAT,
        0o600,
    )

    try:

        forged = RotationExecutionLease(
            vault.path,
            lock_path,
            fd,
            vault=vault,
        )

        assert not forged.active

        with pytest.raises(RotationLockError):

            with rotation_execution_lock(
                vault.path,
                vault=vault,
                lease=forged,
            ):
                pass

    finally:

        os.close(fd)


def test_database_replacement_detected(vault):

    with rotation_execution_lock(
        vault.path,
        vault=vault,
    ) as lease:

        original = vault.path.with_suffix(".original")

        vault.path.rename(original)

        vault.path.touch(mode=0o600)

        with pytest.raises(RotationLockError):

            lease.require_owner(vault.path)


def test_lock_permission_change_detected(vault):

    with rotation_execution_lock(
        vault.path,
        vault=vault,
    ) as lease:

        make_lock_permissions_unsafe(get_rotation_lock_path(vault.path))

        with pytest.raises(RotationLockError):

            lease.require_owner(vault.path)


def test_valid_ownership_does_not_cancel(vault):

    with rotation_execution_lock(
        vault.path,
        vault=vault,
    ) as lease:

        callback = ownership_cancellation_callback(
            lease,
            vault.path,
            vault,
        )

        assert callback() is False


def test_invalidated_session_requests_cancellation(vault):

    with rotation_execution_lock(
        vault.path,
        vault=vault,
    ) as lease:

        callback = ownership_cancellation_callback(
            lease,
            vault.path,
            vault,
        )

        vault.lock()

        assert callback() is True


def test_released_lease_requests_cancellation(vault):

    with rotation_execution_lock(
        vault.path,
        vault=vault,
    ) as lease:

        callback = ownership_cancellation_callback(
            lease,
            vault.path,
            vault,
        )

    assert callback() is True


def test_existing_cancellation_callback_preserved(vault):

    with rotation_execution_lock(
        vault.path,
        vault=vault,
    ) as lease:

        callback = ownership_cancellation_callback(
            lease,
            vault.path,
            vault,
            lambda: True,
        )

        assert callback() is True


def test_callback_invalidating_session_stops_execution(vault):

    def invalidate():

        vault.lock()

        return False

    with rotation_execution_lock(
        vault.path,
        vault=vault,
    ) as lease:

        callback = ownership_cancellation_callback(
            lease,
            vault.path,
            vault,
            invalidate,
        )

        assert callback() is True
