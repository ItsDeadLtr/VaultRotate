import os
import sqlite3
from contextlib import closing
from pathlib import Path

from vaultrotate.storage.private_temporary import create_private_temporary


def backup_vault(vault, destination: Path) -> Path:
    if not vault.is_unlocked:
        raise PermissionError("The vault is locked.")

    destination = Path(destination).expanduser()

    if destination.resolve() == vault.path.resolve():
        raise ValueError("Cannot overwrite the active vault.")

    if destination.exists():
        raise FileExistsError("Backup already exists.")

    if not destination.parent.is_dir():
        raise ValueError("Backup directory does not exist.")

    fd, temporary = create_private_temporary(
        destination.parent, ".vaultrotate-"
    )
    try:
        os.close(fd)
        with (
            closing(sqlite3.connect(vault.path)) as source,
            closing(sqlite3.connect(temporary)) as target,
        ):
            source.backup(target)

            result = target.execute(
                "PRAGMA integrity_check"
            ).fetchone()

            if result != ("ok",):
                raise RuntimeError(
                    "Backup integrity check failed."
                )

        # Windows requires a writable handle for fsync. No data is changed.
        with temporary.open("r+b") as file:
            os.fsync(file.fileno())

        os.link(temporary, destination)

        return destination

    finally:
        temporary.unlink(missing_ok=True)
