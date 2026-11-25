import sys

from PySide6.QtWidgets import QApplication, QDialog

from vaultrotate.ui.main_window import MainWindow
from vaultrotate.ui.vault_dialog import VaultDialog
from vaultrotate.storage.vault import Vault


def main():
    app = QApplication(sys.argv)

    app.setApplicationName("VaultRotate")
    app.setApplicationDisplayName(
        "VaultRotate by DeadLtr_"
    )
    app.setOrganizationName("DeadLtr_")
    app.setApplicationVersion("0.1.0")
    app.setStyle("Fusion")

    vault = Vault()

    dialog = VaultDialog(vault)

    if dialog.exec() != QDialog.DialogCode.Accepted:
        vault.lock()
        return 0

    window = MainWindow()
    window.vault = vault

    app.aboutToQuit.connect(vault.lock)

    window.show()

    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
