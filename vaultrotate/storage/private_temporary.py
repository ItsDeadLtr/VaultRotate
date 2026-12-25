"""Create temporary output files with private permissions before writing."""

import os
import secrets
import tempfile
from pathlib import Path


def create_private_temporary(directory: Path, prefix: str) -> tuple[int, Path]:
    if os.name != "nt":
        fd, filename = tempfile.mkstemp(prefix=prefix, dir=directory)
        path = Path(filename)
        try:
            os.fchmod(fd, 0o600)
        except BaseException:
            os.close(fd)
            path.unlink(missing_ok=True)
            raise
        return fd, path

    # Windows chmod() only controls the read-only attribute. Create the
    # file with a protected current-user ACL before any secrets are written.
    import msvcrt

    import pywintypes
    import win32api
    import win32con
    import win32file

    from vaultrotate.storage.windows_rotation_lock import (
        _require_local_ntfs,
        _require_private_dacl,
        private_attributes,
    )

    directory = directory.resolve(strict=True)
    for _ in range(16):
        path = directory / (prefix + secrets.token_hex(16))
        _require_local_ntfs(path)

        try:
            handle = win32file.CreateFile(
                str(path),
                win32con.GENERIC_READ | win32con.GENERIC_WRITE,
                0,
                private_attributes(),
                win32con.CREATE_NEW,
                win32con.FILE_ATTRIBUTE_NORMAL,
                None,
            )
        except pywintypes.error as error:
            # CREATE_NEW never opens or truncates an existing file.
            if error.winerror in (80, 183):
                continue
            raise

        try:
            _require_private_dacl(handle)
            raw = handle.Detach()
            handle = None
            try:
                fd = msvcrt.open_osfhandle(
                    raw, os.O_RDWR | os.O_BINARY | os.O_NOINHERIT
                )
            except BaseException:
                win32api.CloseHandle(raw)
                raise
            return fd, path
        except BaseException:
            # Close the PyHANDLE only if it still owns a handle.
            if handle is not None:
                handle.Close()
            path.unlink(missing_ok=True)
            raise

    raise FileExistsError("Unable to create a private temporary file.")
