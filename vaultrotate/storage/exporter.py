import csv
import os
import tempfile

from pathlib import Path
from dataclasses import dataclass

from vaultrotate.storage.inventory import list_accounts
from vaultrotate.storage.credentials import CredentialStore


@dataclass(frozen=True)
class ExportResult:
    exported: int


def export_credentials(vault, destination):
    if not vault.is_unlocked:
        raise PermissionError("The vault is locked.")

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

    fd, filename = tempfile.mkstemp(
        prefix=".vaultrotate-export-",
        dir=destination.parent,
    )

    temporary = Path(filename)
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

        temporary.chmod(0o600)

        if not vault.is_unlocked:
            raise PermissionError("The vault is locked.")

        os.link(temporary, destination)

        return ExportResult(exported=exported)

    finally:
        temporary.unlink(missing_ok=True)
