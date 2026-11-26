from vaultrotate.ui.backup_verify_dialog import BackupVerifyDialog
from datetime import datetime
from pathlib import Path

from PySide6.QtGui import QAction
from PySide6.QtWidgets import QFileDialog, QMessageBox

from vaultrotate.storage.backup import backup_vault


class BackupController:

    def __init__(self, window, vault):
        self.window = window
        self.vault = vault

        self.menu = window.menuBar().addMenu("Backup")

        self.backup_action = QAction(
            "Create Encrypted Backup",
            window,
        )

        self.backup_action.triggered.connect(
            self.create_backup
        )

        self.menu.addAction(self.backup_action)

        self.verify_action = QAction("Verify Encrypted Backup", window)
        self.verify_action.triggered.connect(self.verify_backup_file)
        self.menu.addAction(self.verify_action)

    def create_backup(self):
        if not self.vault.is_unlocked:
            return

        timestamp = datetime.now().strftime(
            "%Y-%m-%d_%H-%M-%S"
        )

        filename = (
            f"VaultRotate_Backup_{timestamp}.vault"
        )

        destination, _ = QFileDialog.getSaveFileName(
            self.window,
            "Create Encrypted Vault Backup",
            str(Path.home() / filename),
            "VaultRotate Backup (*.vault)",
        )

        if not destination:
            return

        if not self.vault.is_unlocked:
            return

        path = Path(destination)

        if path.suffix.lower() != ".vault":
            path = path.with_suffix(".vault")

        try:
            backup_vault(self.vault, path)

        except FileExistsError:
            QMessageBox.warning(
                self.window,
                "Backup Not Created",
                "A backup with this name already exists.",
            )
            return

        except Exception:
            QMessageBox.critical(
                self.window,
                "Backup Failed",
                "Unable to create the encrypted backup.",
            )
            return

        QMessageBox.information(
            self.window,
            "Backup Complete",
            "Your encrypted backup was created successfully.\n\n"
            "Keep your master password safe. It is required "
            "to access the backup.",
        )

    def verify_backup_file(self):
        if self.vault.is_unlocked:
            dialog = BackupVerifyDialog(self.window)
            dialog.exec()
