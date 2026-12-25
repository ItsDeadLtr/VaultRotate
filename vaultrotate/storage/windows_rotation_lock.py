"""Windows native rotation locks on local NTFS volumes.

The handle is non-inheritable, denies delete/rename while held, and owns an
exclusive byte-range lock. A protected, current-user-only DACL is required
both at admission and during lease validation. Never repair an existing
unsafe lock file automatically.
"""

import os

import pywintypes
import win32api
import win32con
import win32file
import win32security

# Win32 constants (including ones not exported by all pywin32 releases).
_OPEN_REPARSE_POINT = 0x00200000
_REPARSE_POINT = 0x400
_DIRECTORY = 0x10
_FILE_TYPE_DISK = 1
_FILE_ALL_ACCESS = 0x001F01FF
_FILE_READ_ATTRIBUTES = 0x80
_SE_DACL_PROTECTED = 0x1000
_LOCKFILE_EXCLUSIVE_LOCK = 2
_LOCKFILE_FAIL_IMMEDIATELY = 1
_ERROR_LOCK_VIOLATION = 33
_ERROR_SHARING_VIOLATION = 32
_SHARE = win32con.FILE_SHARE_READ | win32con.FILE_SHARE_WRITE


class WindowsLockError(RuntimeError):
    pass


class WindowsLockBusyError(WindowsLockError):
    pass


def current_user_sid():
    token = win32security.OpenProcessToken(
        win32api.GetCurrentProcess(), win32con.TOKEN_QUERY
    )
    try:
        return win32security.GetTokenInformation(
            token, win32security.TokenUser
        )[0]
    finally:
        token.Close()


def private_attributes():
    sid = win32security.ConvertSidToStringSid(current_user_sid())
    attributes = pywintypes.SECURITY_ATTRIBUTES()
    attributes.bInheritHandle = False
    attributes.SECURITY_DESCRIPTOR = (
        win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
            f"O:{sid}D:P(A;;FA;;;{sid})", 1
        )
    )
    return attributes


def _identity(handle):
    if win32file.GetFileType(handle) != _FILE_TYPE_DISK:
        raise WindowsLockError("Lock is not a disk file.")
    info = win32file.GetFileInformationByHandle(handle)
    if (
        info[0] & (_DIRECTORY | _REPARSE_POINT)
        or info[7] != 1
        or info[5] != 0
        or info[6] != 0
        or not (info[8] or info[9])
    ):
        raise WindowsLockError("Unsafe rotation lock file.")
    return info[4], info[8], info[9]


def _require_private_dacl(handle):
    descriptor = win32security.GetSecurityInfo(
        handle,
        win32security.SE_FILE_OBJECT,
        win32security.OWNER_SECURITY_INFORMATION
        | win32security.DACL_SECURITY_INFORMATION,
    )
    sid = win32security.ConvertSidToStringSid(current_user_sid())
    owner = descriptor.GetSecurityDescriptorOwner()
    dacl = descriptor.GetSecurityDescriptorDacl()
    control, _ = descriptor.GetSecurityDescriptorControl()
    if (
        owner is None
        or win32security.ConvertSidToStringSid(owner) != sid
        or not control & _SE_DACL_PROTECTED
        or dacl is None
        or dacl.GetAceCount() != 1
    ):
        raise WindowsLockError("Unsafe rotation lock permissions.")
    ace = dacl.GetAce(0)
    if (
        len(ace) != 3
        or ace[:2] != ((0, 0), _FILE_ALL_ACCESS)
        or win32security.ConvertSidToStringSid(ace[2]) != sid
    ):
        raise WindowsLockError("Unsafe rotation lock permissions.")


def _require_local_ntfs(path):
    root = win32file.GetVolumePathName(os.fspath(path.parent))
    if (
        win32file.GetDriveType(root) != 3  # DRIVE_FIXED
        or win32api.GetVolumeInformation(root)[4].upper() != "NTFS"
    ):
        raise WindowsLockError("Rotation locking requires local NTFS.")


def validate_lock(handle, path):
    try:
        opened = _identity(handle)
        _require_private_dacl(handle)
        # Open the path itself without following a final reparse point.
        # No delete sharing on the owned handle prevents replacement.
        current = win32file.CreateFile(
            os.fspath(path),
            _FILE_READ_ATTRIBUTES | win32con.READ_CONTROL,
            _SHARE,
            None,
            win32con.OPEN_EXISTING,
            _OPEN_REPARSE_POINT,
            None,
        )
        try:
            if _identity(current) != opened:
                raise WindowsLockError("Rotation lock identity changed.")
        finally:
            current.Close()
    except pywintypes.error as error:
        raise WindowsLockError("Rotation lock validation failed.") from error


def acquire_lock(path):
    handle = None
    try:
        _require_local_ntfs(path)
        handle = win32file.CreateFile(
            os.fspath(path),
            win32con.GENERIC_READ | win32con.GENERIC_WRITE,
            _SHARE,
            private_attributes(),
            win32con.OPEN_ALWAYS,
            _OPEN_REPARSE_POINT,
            None,
        )
        _identity(handle)
        _require_private_dacl(handle)
        # A lock can extend beyond EOF; the sidecar remains empty.
        win32file.LockFileEx(
            handle,
            _LOCKFILE_EXCLUSIVE_LOCK | _LOCKFILE_FAIL_IMMEDIATELY,
            1,
            0,
            pywintypes.OVERLAPPED(),
        )
        validate_lock(handle, path)
        return handle
    except pywintypes.error as error:
        if handle is not None:
            handle.Close()
        if error.winerror in (_ERROR_LOCK_VIOLATION, _ERROR_SHARING_VIOLATION):
            raise WindowsLockBusyError("Another operation owns the lock.") from None
        raise WindowsLockError("Unable to acquire secure rotation lock.") from None
    except BaseException:
        if handle is not None:
            handle.Close()
        raise
