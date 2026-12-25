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


def assert_private_file_permissions(path):
    if os.name != "nt":
        import stat

        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        return

    import win32security

    from vaultrotate.storage.windows_rotation_lock import current_user_sid

    descriptor = win32security.GetNamedSecurityInfo(
        str(path),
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
