import sys

from pathlib import Path
from tempfile import TemporaryDirectory

from PySide6.QtWidgets import QApplication

from vaultrotate.storage.vault import Vault
from vaultrotate.storage.credentials import CredentialStore
from vaultrotate.core.models import Credential
from vaultrotate.ui.security_dashboard import SecurityDashboard
from vaultrotate.ui.theme import STYLESHEET


def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")

    with TemporaryDirectory() as directory:

        vault = Vault(
            Path(directory) / "demo.db"
        )

        vault.create(
            "Dummy-Dashboard-Master-Password!"
        )

        store = CredentialStore(vault)

        accounts = [
            ("Demo Mail", "password"),
            ("Demo Gaming", "password"),
            ("Demo Shopping", "12345678"),
            ("Demo Cloud", "K7!vQ2#xR9@mL4$zT8&nW6"),
            ("Demo Development", "B9!qT6#jW2$xY8@mR4"),
            ("Demo Forum", "qwerty"),
        ]

        for index, (name, password) in enumerate(
            accounts
        ):
            store.add(
                Credential(
                    name=name,
                    url=(
                        f"https://demo{index}.example.invalid"
                    ),
                    username="dummy-user",
                    password=password,
                )
            )

        window = SecurityDashboard(vault)
        window.setWindowTitle(
            "VaultRotate - Dashboard Preview"
        )
        window.setStyleSheet(STYLESHEET)
        window.resize(1100, 720)
        window.show()

        try:
            result = app.exec()

        finally:
            window.clear()
            vault.lock()

    return result


if __name__ == "__main__":
    sys.exit(main())
