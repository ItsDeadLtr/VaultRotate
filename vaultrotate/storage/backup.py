import os
import sqlite3
import tempfile

from contextlib import closing
from pathlib import Path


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

    fd, filename = tempfile.mkstemp(
        prefix=".vaultrotate-",
        dir=destination.parent,
    )

    os.close(fd)
    temporary = Path(filename)

    try:
        with closing(sqlite3.connect(vault.path)) as source:
            with closing(sqlite3.connect(temporary)) as target:
                source.backup(target)

                result = target.execute(
                    "PRAGMA integrity_check"
                ).fetchone()

                if result != ("ok",):
                    raise RuntimeError(
                        "Backup integrity check failed."
                    )

        temporary.chmod(0o600)

        with temporary.open("rb") as file:
            os.fsync(file.fileno())

        os.link(temporary, destination)

        return destination

    finally:
        temporary.unlink(missing_ok=True)
