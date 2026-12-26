import csv
import os
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from vaultrotate.storage.credentials import CredentialStore
from vaultrotate.storage.inventory import list_accounts
from vaultrotate.storage.private_temporary import create_private_temporary
from vaultrotate.storage.manual_rotation import has_pending_manual_rotation


class PendingManualRotationExportError(RuntimeError):
    pass


@dataclass(frozen=True)
class ExportResult:
    exported: int


def export_credentials(vault, destination):
    if not vault.is_unlocked:
        raise PermissionError("The vault is locked.")

    # Reserve the database writer lock for a consistent export. A newly staged
    # password must not be silently omitted from the exported account inventory.
    with vault._session_lock:
        if not vault.is_unlocked:
            raise PermissionError("The vault is locked.")
        with closing(sqlite3.connect(vault.path)) as reservation, reservation:
            reservation.execute("BEGIN IMMEDIATE")
            if has_pending_manual_rotation(reservation):
                raise PendingManualRotationExportError("Resolve staged manual passwords before exporting CSV.")
            return _export_credentials(vault, destination)


def _export_credentials(vault, destination):
    destination = Path(destination).expanduser()

    if destination.suffix.lower() != ".csv":
        raise ValueError("Export must use a CSV extension.")

    if destination.resolve() == vault.path.resolve():
        raise ValueError("Cannot overwrite the vault.")

    if destination.exists():
        raise FileExistsError("Destination already exists.")

    if not destination.parent.is_dir():
        raise ValueError("Destination directory does not exist.")

    store = CredentialStore(vault)

    fd, temporary = create_private_temporary(
        destination.parent, ".vaultrotate-export-"
    )
    exported = 0

    try:
        with os.fdopen(
            fd,
            "w",
            encoding="utf-8",
            newline="",
        ) as file:

            writer = csv.DictWriter(
                file,
                fieldnames=[
                    "name",
                    "url",
                    "username",
                    "password",
                    "note",
                ],
            )

            writer.writeheader()

            for account in list_accounts(vault):

                if not vault.is_unlocked:
                    raise PermissionError(
                        "The vault is locked."
                    )

                credential = store.get(account.id)

                if credential is None:
                    raise RuntimeError(
                        "Credential unavailable."
                    )

                writer.writerow({
                    "name": credential.name,
                    "url": credential.url,
                    "username": credential.username,
                    "password": (
                        credential.password.get_secret_value()
                    ),
                    "note": (
                        credential.notes.get_secret_value()
                    ),
                })

                exported += 1

            file.flush()
            os.fsync(file.fileno())

        if not vault.is_unlocked:
            raise PermissionError("The vault is locked.")

        os.link(temporary, destination)

        return ExportResult(exported=exported)

    finally:
        temporary.unlink(missing_ok=True)
