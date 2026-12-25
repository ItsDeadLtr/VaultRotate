from lock_platform_helpers import make_lock_permissions_unsafe, make_symlink

import os
import stat
import subprocess
import sys

from concurrent.futures import ThreadPoolExecutor

import pytest

from vaultrotate.storage.rotation_lock import (
    RotationLockError,
    RotationLockBusyError,
    RotationExecutionLease,
    rotation_execution_lock,
    get_rotation_lock_path,
)


@pytest.fixture
def database(tmp_path):

    path = tmp_path / "vault.db"

    path.touch(mode=0o600)

    return path


def test_lock_acquisition(database):

    with rotation_execution_lock(database) as lease:

        assert isinstance(
            lease,
            RotationExecutionLease,
        )

        assert lease.active

        lease.require_owner(database)


def test_lease_invalid_after_release(database):

    with rotation_execution_lock(database) as lease:

        assert lease.active

    assert not lease.active

    with pytest.raises(RotationLockError):

        lease.require_owner(database)


def test_lock_can_be_reacquired(database):

    with rotation_execution_lock(database):
        pass

    with rotation_execution_lock(database) as lease:

        assert lease.active


def test_competing_same_process_lock_blocked(database):

    with rotation_execution_lock(database):

        with pytest.raises(RotationLockBusyError):

            with rotation_execution_lock(database):
                pytest.fail(
                    "Competing lock acquired."
                )


def test_explicit_nested_lease_allowed(database):

    with rotation_execution_lock(database) as outer:

        with rotation_execution_lock(
            database,
            lease=outer,
        ) as inner:

            assert inner is outer
            assert inner.active

        assert outer.active

    assert not outer.active


def test_nested_release_does_not_release_owner(database):

    with rotation_execution_lock(database) as outer:

        with rotation_execution_lock(
            database,
            lease=outer,
        ):
            pass

        with pytest.raises(RotationLockBusyError):

            with rotation_execution_lock(database):
                pass


def test_expired_nested_lease_rejected(database):

    with rotation_execution_lock(database) as lease:
        pass

    with pytest.raises(RotationLockError):

        with rotation_execution_lock(
            database,
            lease=lease,
        ):
            pass


@pytest.mark.parametrize(
    "lease",
    [False, True, "invalid", object()],
)
def test_forged_lease_rejected(database, lease):

    with pytest.raises(RotationLockError):

        with rotation_execution_lock(
            database,
            lease=lease,
        ):
            pass


def test_different_vaults_independent(
    database,
    tmp_path,
):

    second = tmp_path / "second.db"
    second.touch(mode=0o600)

    with rotation_execution_lock(database) as first:

        with rotation_execution_lock(second) as other:

            assert first.active
            assert other.active


def test_cross_vault_lease_rejected(
    database,
    tmp_path,
):

    second = tmp_path / "second.db"
    second.touch(mode=0o600)

    with rotation_execution_lock(database) as lease:

        with pytest.raises(RotationLockError):

            with rotation_execution_lock(
                second,
                lease=lease,
            ):
                pass


def test_cross_thread_lease_rejected(database):

    def competing_thread(lease):

        with rotation_execution_lock(
            database,
            lease=lease,
        ):
            pass

    with rotation_execution_lock(database) as lease:

        with ThreadPoolExecutor(
            max_workers=1
        ) as executor:

            future = executor.submit(
                competing_thread,
                lease,
            )

            with pytest.raises(RotationLockError):

                future.result(timeout=5)


def test_cross_thread_competitor_blocked(database):

    def competing_thread():

        with rotation_execution_lock(database):
            pass

    with rotation_execution_lock(database):

        with ThreadPoolExecutor(
            max_workers=1
        ) as executor:

            future = executor.submit(
                competing_thread
            )

            with pytest.raises(RotationLockBusyError):

                future.result(timeout=5)


def test_exception_releases_lock(database):

    with pytest.raises(RuntimeError):

        with rotation_execution_lock(database):

            raise RuntimeError(
                "Simulated application failure."
            )

    with rotation_execution_lock(database) as lease:

        assert lease.active


def test_lock_file_retained(database):

    lock_path = get_rotation_lock_path(database)

    with rotation_execution_lock(database):

        assert lock_path.is_file()

    assert lock_path.is_file()


def test_lock_file_permissions(database):

    with rotation_execution_lock(database):

        metadata = get_rotation_lock_path(
            database
        ).stat()

        if os.name == "nt":
            import win32security
            from vaultrotate.storage.windows_rotation_lock import current_user_sid

            descriptor = win32security.GetNamedSecurityInfo(
                str(get_rotation_lock_path(database)),
                win32security.SE_FILE_OBJECT,
                win32security.OWNER_SECURITY_INFORMATION
                | win32security.DACL_SECURITY_INFORMATION,
            )
            sid = win32security.ConvertSidToStringSid(current_user_sid())
            assert win32security.ConvertSidToStringSid(
                descriptor.GetSecurityDescriptorOwner()
            ) == sid
            assert descriptor.GetSecurityDescriptorControl()[0] & 0x1000
            dacl = descriptor.GetSecurityDescriptorDacl()
            assert dacl.GetAceCount() == 1
            header, mask, trustee = dacl.GetAce(0)
            assert (header, mask) == ((0, 0), 0x001F01FF)
            assert win32security.ConvertSidToStringSid(trustee) == sid
        else:
            assert stat.S_IMODE(metadata.st_mode) == 0o600


def test_lock_file_contains_no_data(database):

    with rotation_execution_lock(database):

        assert get_rotation_lock_path(database).stat().st_size == 0


def test_insecure_lock_permissions_rejected(database):

    lock_path = get_rotation_lock_path(database)

    lock_path.touch()
    make_lock_permissions_unsafe(lock_path)

    with pytest.raises(RotationLockError):

        with rotation_execution_lock(database):
            pass


def test_lock_symlink_rejected(database, tmp_path):

    target = tmp_path / "unrelated.txt"

    target.write_text("Do not modify")

    lock_path = get_rotation_lock_path(database)

    make_symlink(lock_path, target)

    with pytest.raises(RotationLockError):

        with rotation_execution_lock(database):
            pass

    assert target.read_text() == "Do not modify"


def test_database_symlink_uses_same_lock(
    database,
    tmp_path,
):

    alias = tmp_path / "alias.db"

    make_symlink(alias, database)

    with rotation_execution_lock(database):

        with pytest.raises(RotationLockBusyError):

            with rotation_execution_lock(alias):
                pass


def test_hardlinked_database_rejected(
    database,
    tmp_path,
):

    alias = tmp_path / "hardlink.db"

    os.link(database, alias)

    with pytest.raises(RotationLockError):

        with rotation_execution_lock(alias):
            pass


def test_missing_database_rejected(tmp_path):

    with pytest.raises(RotationLockError):

        with rotation_execution_lock(
            tmp_path / "missing.db"
        ):
            pass


def test_directory_rejected(tmp_path):

    with pytest.raises(RotationLockError):

        with rotation_execution_lock(tmp_path):
            pass


def test_competing_process_blocked(database):

    code = """
import sys

from vaultrotate.storage.rotation_lock import (
    rotation_execution_lock,
    RotationLockBusyError,
)

try:
    with rotation_execution_lock(sys.argv[1]):
        sys.exit(2)
except RotationLockBusyError:
    sys.exit(0)
"""

    with rotation_execution_lock(database):

        result = subprocess.run(
            [
                sys.executable,
                "-c",
                code,
                str(database),
            ],
            capture_output=True,
            timeout=10,
        )

        assert result.returncode == 0, result.stderr


def test_process_exit_releases_lock(database):

    code = """
import sys
import os

from vaultrotate.storage.rotation_lock import (
    rotation_execution_lock,
)

with rotation_execution_lock(sys.argv[1]):
    os._exit(0)
"""

    result = subprocess.run(
        [
            sys.executable,
            "-c",
            code,
            str(database),
        ],
        capture_output=True,
        timeout=10,
    )

    assert result.returncode == 0

    with rotation_execution_lock(database) as lease:

        assert lease.active


def test_terminated_process_releases_lock(database):

    code = """
import sys
import time

from vaultrotate.storage.rotation_lock import (
    rotation_execution_lock,
)

with rotation_execution_lock(sys.argv[1]):
    print("LOCKED", flush=True)
    time.sleep(60)
"""

    process = subprocess.Popen(
        [
            sys.executable,
            "-c",
            code,
            str(database),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    # Windows select() only accepts sockets, not subprocess pipes.
    with ThreadPoolExecutor(max_workers=1) as executor:
        try:
            line = executor.submit(process.stdout.readline)
            assert line.result(timeout=10).strip() == "LOCKED"

            with pytest.raises(RotationLockBusyError):
                with rotation_execution_lock(database):
                    pass
        finally:
            process.kill()
            process.communicate(timeout=10)

    with rotation_execution_lock(database) as lease:

        assert lease.active


def test_replaced_lock_identity_detected(database):

    with rotation_execution_lock(database) as lease:

        lock_path = get_rotation_lock_path(database)

        # Simulated tampering in an isolated test directory.
        if os.name == "nt":
            # Windows refuses deletion while the native handle is held.
            with pytest.raises(PermissionError):
                lock_path.unlink()
            lease.require_owner(database)
        else:
            lock_path.unlink()
            lock_path.touch(mode=0o600)

            with pytest.raises(RotationLockError):
                lease.require_owner(database)


def test_unsupported_platform_fails_closed(
    database,
    monkeypatch,
):

    monkeypatch.setattr(
        "vaultrotate.storage.rotation_lock.fcntl",
        None,
    )
    monkeypatch.setattr(
        "vaultrotate.storage.rotation_lock.windows_lock",
        None,
    )

    with pytest.raises(RotationLockError):

        with rotation_execution_lock(database):
            pass

def test_hardlinked_lock_file_rejected(database, tmp_path):
    lock_path = get_rotation_lock_path(database)
    with rotation_execution_lock(database):
        pass
    os.link(lock_path, tmp_path / "lock-alias")
    with pytest.raises(RotationLockError):
        with rotation_execution_lock(database):
            pytest.fail("Hard-linked lock was accepted.")
