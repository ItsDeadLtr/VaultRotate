from pathlib import Path
from PySide6.QtGui import QIcon
from vaultrotate.ui.export_controller import ExportController
from vaultrotate.ui.backup_controller import BackupController
import sys

from PySide6.QtWidgets import QApplication, QDialog

from vaultrotate.ui.main_window import MainWindow
from vaultrotate.ui.vault_dialog import VaultDialog
from vaultrotate.ui.session_controller import SessionController
from vaultrotate.storage.vault import Vault


def main():
    app = QApplication(sys.argv)
    app.setWindowIcon(QIcon(str(Path(__file__).resolve().parent / "vaultrotate" / "assets" / "vaultrotate.png")))

    app.setApplicationName("VaultRotate")
    app.setApplicationDisplayName(
        "VaultRotate by DeadLtr_"
    )
    app.setOrganizationName("DeadLtr_")
    app.setApplicationVersion("0.1.0")
    app.setStyle("Fusion")
    app.setQuitOnLastWindowClosed(False)

    vault = Vault()

    dialog = VaultDialog(vault)

    if dialog.exec() != QDialog.DialogCode.Accepted:
        vault.lock()
        return 0

    window = MainWindow()
    window.vault = vault
    window.accounts_page.set_vault(vault)
    window.security_dashboard.set_vault(vault)
    window.load_action_required(vault)

    controller = SessionController(
        app,
        window,
        vault,
    )

    window.session_controller = controller
    window.backup_controller = BackupController(window, vault)
    window.export_controller = ExportController(window, vault)

    app.setQuitOnLastWindowClosed(True)

    window.show()

    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
