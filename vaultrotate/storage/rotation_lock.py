import os
import secrets
import stat
from contextlib import contextmanager
from pathlib import Path
from threading import Lock, get_ident

try:
    import fcntl
except ImportError:
    fcntl = None


try:
    if os.name == "nt":
        from vaultrotate.storage import windows_rotation_lock as windows_lock
    else:
        windows_lock = None
except ImportError:
    windows_lock = None


class RotationLockError(RuntimeError):
    pass


class RotationLockBusyError(RotationLockError):
    pass


_issued_leases = set()
_registry_lock = Lock()


def _register(lease):

    with _registry_lock:
        _issued_leases.add(lease)


def _unregister(lease):

    with _registry_lock:
        _issued_leases.discard(lease)


def _is_registered(lease):

    with _registry_lock:
        return lease in _issued_leases


def canonical_database_path(database_path):

    try:

        path = Path(database_path).resolve(strict=True)

        metadata = path.stat()

    except (OSError, RuntimeError, TypeError, ValueError):

        raise RotationLockError(
            "Vault database unavailable."
        ) from None

    if not stat.S_ISREG(metadata.st_mode):

        raise RotationLockError(
            "Invalid vault database file."
        )

    if metadata.st_nlink != 1:

        raise RotationLockError(
            "Hard-linked vault databases are unsupported."
        )

    return path


def database_identity(database_path):

    path = canonical_database_path(database_path)

    try:

        metadata = path.stat()

    except OSError:

        raise RotationLockError(
            "Vault database identity unavailable."
        ) from None

    return (
        metadata.st_dev,
        metadata.st_ino,
    )


def get_rotation_lock_path(database_path):

    path = canonical_database_path(database_path)

    return path.with_name(
        path.name + ".rotation.lock"
    )


class RotationExecutionLease:

    def __init__(
        self,
        database_path,
        lock_path,
        fd,
        *,
        vault=None,
    ):

        self._database_path = canonical_database_path(
            database_path
        )

        self._database_identity = database_identity(
            database_path
        )

        self._lock_path = lock_path
        self._fd = fd

        self._pid = os.getpid()
        self._thread_id = get_ident()

        self._execution_id = secrets.token_hex(32)

        self._vault = vault
        self._session_epoch = None

        self._active = True

        if vault is not None:

            if canonical_database_path(
                vault.path
            ) != self._database_path:

                raise RotationLockError(
                    "Execution vault identity mismatch."
                )

            epoch, unlocked = vault.session_snapshot()

            if not unlocked:

                raise RotationLockError(
                    "Vault must be unlocked."
                )

            self._session_epoch = epoch

    @property
    def execution_id(self):

        return self._execution_id

    @property
    def active(self):

        if (
            not self._active
            or self._pid != os.getpid()
            or self._thread_id != get_ident()
            or not _is_registered(self)
        ):

            return False

        if self._vault is not None:

            return self._vault.is_current_session(
                self._session_epoch
            )

        return True

    def require_owner(self, database_path, *, vault=None):

        if not self.active:

            raise RotationLockError(
                "Rotation execution ownership is invalid."
            )

        if vault is not None and vault is not self._vault:

            raise RotationLockError(
                "Rotation execution session mismatch."
            )

        if canonical_database_path(
            database_path
        ) != self._database_path:

            raise RotationLockError(
                "Rotation execution vault mismatch."
            )

        if database_identity(
            database_path
        ) != self._database_identity:

            raise RotationLockError(
                "Vault database identity changed."
            )

        if os.name == "nt":
            if windows_lock is None:
                raise RotationLockError("OS-level rotation locking is unsupported.")
            try:
                windows_lock.validate_lock(self._fd, self._lock_path)
            except windows_lock.WindowsLockError:
                raise RotationLockError("Rotation lock identity changed.") from None
            return

        try:

            opened = os.fstat(self._fd)

            current = self._lock_path.stat(
                follow_symlinks=False
            )

        except OSError:

            raise RotationLockError(
                "Rotation lock identity unavailable."
            ) from None

        if (
            opened.st_dev != current.st_dev
            or opened.st_ino != current.st_ino
            or opened.st_nlink != 1
            or not stat.S_ISREG(current.st_mode)
            or current.st_uid != os.getuid()
            or stat.S_IMODE(current.st_mode) != 0o600
        ):

            raise RotationLockError(
                "Rotation lock identity changed."
            )


@contextmanager
def rotation_execution_lock(
    database_path,
    *,
    lease=None,
    vault=None,
):

    database_path = canonical_database_path(
        database_path
    )

    if lease is not None:

        if type(lease) is not RotationExecutionLease:

            raise RotationLockError(
                "Invalid rotation execution lease."
            )

        lease.require_owner(
            database_path,
            vault=vault,
        )

        yield lease

        return

    if os.name == "nt":
        if windows_lock is None:
            raise RotationLockError("OS-level rotation locking is unsupported.")
        lock_path = get_rotation_lock_path(database_path)
        handle = None
        owner = None
        try:
            try:
                handle = windows_lock.acquire_lock(lock_path)
            except windows_lock.WindowsLockBusyError:
                raise RotationLockBusyError(
                    "Another rotation operation owns this vault."
                ) from None
            except windows_lock.WindowsLockError:
                raise RotationLockError(
                    "Unable to acquire secure rotation lock."
                ) from None
            owner = RotationExecutionLease(
                database_path, lock_path, handle, vault=vault
            )
            _register(owner)
            owner.require_owner(database_path, vault=vault)
            yield owner
        finally:
            if owner is not None:
                owner._active = False
                _unregister(owner)
            if handle is not None:
                handle.Close()
        return

    if fcntl is None:

        raise RotationLockError(
            "OS-level rotation locking is unsupported."
        )

    if not hasattr(os, "O_NOFOLLOW"):

        raise RotationLockError(
            "Secure lock-file opening is unavailable."
        )

    lock_path = get_rotation_lock_path(
        database_path
    )

    flags = (
        os.O_RDWR
        | os.O_CREAT
        | os.O_NOFOLLOW
        | os.O_NONBLOCK
    )

    flags |= getattr(os, "O_CLOEXEC", 0)

    fd = None
    owner = None

    try:

        try:

            fd = os.open(
                lock_path,
                flags,
                0o600,
            )

            os.set_inheritable(fd, False)

            metadata = os.fstat(fd)

            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_uid != os.getuid()
                or metadata.st_nlink != 1
                or stat.S_IMODE(metadata.st_mode) != 0o600
            ):

                raise RotationLockError(
                    "Unsafe rotation lock file."
                )

            fcntl.flock(
                fd,
                fcntl.LOCK_EX | fcntl.LOCK_NB,
            )

        except BlockingIOError:

            raise RotationLockBusyError(
                "Another rotation operation owns this vault."
            ) from None

        except OSError:

            raise RotationLockError(
                "Unable to acquire secure rotation lock."
            ) from None

        owner = RotationExecutionLease(
            database_path,
            lock_path,
            fd,
            vault=vault,
        )

        _register(owner)

        owner.require_owner(
            database_path,
            vault=vault,
        )

        yield owner

    finally:

        if owner is not None:

            owner._active = False

            _unregister(owner)

        if fd is not None:

            os.close(fd)


def ownership_cancellation_callback(
    lease,
    database_path,
    vault,
    callback=None,
):

    def should_cancel():

        try:

            lease.require_owner(
                database_path,
                vault=vault,
            )

        except RotationLockError:

            return True

        if callback is not None and callback():

            return True

        # Recheck ownership because the supplied
        # cancellation callback may invalidate the session.

        try:

            lease.require_owner(
                database_path,
                vault=vault,
            )

        except RotationLockError:

            return True

        return False

    return should_cancel
