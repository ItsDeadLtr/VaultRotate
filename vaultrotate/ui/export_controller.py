from pathlib import Path
from datetime import datetime

from PySide6.QtGui import QAction
from PySide6.QtWidgets import (
    QDialog,
    QFileDialog,
    QMessageBox,
)

from vaultrotate.storage.exporter import export_credentials, PendingManualRotationExportError
from vaultrotate.ui.reauth_dialog import ReauthDialog


class ExportController:

    def __init__(self, window, vault):
        self.window = window
        self.vault = vault

        self.menu = window.menuBar().addMenu("Export")

        self.action = QAction(
            "Export Credentials to CSV",
            window,
        )

        self.action.triggered.connect(
            self.export_csv
        )

        self.menu.addAction(self.action)

    def export_csv(self):
        if not self.vault.is_unlocked:
            return

        answer = QMessageBox.warning(
            self.window,
            "Unencrypted Credential Export",
            "CSV exports contain plaintext passwords.\n\n"
            "Anyone with access to the exported file "
            "can read your credentials.\n\n"
            "Do not upload the file to cloud storage, "
            "email it, or open it in spreadsheet software."
            "\n\nContinue?",
            QMessageBox.StandardButton.Yes
            | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )

        if answer != QMessageBox.StandardButton.Yes:
            return

        if not self.vault.is_unlocked:
            return

        timestamp = datetime.now().strftime(
            "%Y-%m-%d_%H-%M-%S"
        )

        filename = (
            f"VaultRotate_Export_{timestamp}.csv"
        )

        destination, _ = QFileDialog.getSaveFileName(
            self.window,
            "Export Credentials",
            str(Path.home() / filename),
            "CSV Files (*.csv)",
        )

        if not destination:
            return

        if not self.vault.is_unlocked:
            return

        path = Path(destination)

        if path.suffix.lower() != ".csv":
            path = path.with_suffix(".csv")

        dialog = ReauthDialog(
            self.vault,
            self.window,
        )

        if dialog.exec() != QDialog.DialogCode.Accepted:
            return

        if not self.vault.is_unlocked:
            return

        try:
            result = export_credentials(
                self.vault,
                path,
            )

        except PendingManualRotationExportError:
            QMessageBox.warning(self.window, "Export Blocked",
                "Resolve staged manual changes in Rotation before exporting CSV. "
                "An encrypted backup can preserve pending changes.")
            return

        except FileExistsError:
            QMessageBox.warning(
                self.window,
                "Export Blocked",
                "The destination file already exists.",
            )
            return

        except Exception:
            QMessageBox.critical(
                self.window,
                "Export Failed",
                "Unable to export credentials.",
            )
            return

        QMessageBox.information(
            self.window,
            "Export Complete",
            f"Exported {result.exported} credentials.\n\n"
            "WARNING: The exported file is unencrypted. "
            "Protect it and remove it when no longer needed.",
        )
