"""Platform-specific assertions and isolated test tampering of lock files."""
import os

import pytest


def make_lock_permissions_unsafe(path):
    if os.name != "nt":
        path.chmod(0o644)
        return
    import win32security

    from vaultrotate.storage.windows_rotation_lock import current_user_sid

    acl = win32security.ACL()
    acl.AddAccessAllowedAce(
        win32security.ACL_REVISION, 0x001F01FF, current_user_sid()
    )
    acl.AddAccessAllowedAce(
        win32security.ACL_REVISION,
        0x00120089,  # FILE_GENERIC_READ
        win32security.ConvertStringSidToSid("S-1-1-0"),
    )
    win32security.SetNamedSecurityInfo(
        str(path),
        win32security.SE_FILE_OBJECT,
        win32security.DACL_SECURITY_INFORMATION,
        None, None, acl, None,
    )


def make_symlink(path, target):
    try:
        path.symlink_to(target)
    except OSError as error:
        if os.name == "nt" and getattr(error, "winerror", None) == 1314:
            pytest.skip("Windows runner lacks symlink creation privilege.")
        raise
