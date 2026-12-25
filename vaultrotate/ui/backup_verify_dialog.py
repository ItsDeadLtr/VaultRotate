from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QFileDialog,
)

from vaultrotate.storage.backup_verifier import verify_backup
from vaultrotate.ui.theme import STYLESHEET


class BackupVerifyDialog(QDialog):

    def __init__(self, parent=None):
        super().__init__(parent)

        self.path = None

        self.setWindowTitle("Verify Backup | VaultRotate")
        self.setMinimumWidth(500)
        self.setStyleSheet(STYLESHEET)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(25, 25, 25, 25)
        layout.setSpacing(15)

        heading = QLabel("Verify Encrypted Backup")
        heading.setObjectName("heading")
        layout.addWidget(heading)

        subtitle = QLabel(
            "Authenticate and verify a VaultRotate backup."
        )
        subtitle.setObjectName("subtitle")
        layout.addWidget(subtitle)

        select = QPushButton("Select Backup File")
        select.clicked.connect(self.select_file)
        layout.addWidget(select)

        self.file_label = QLabel("No backup selected")
        self.file_label.setTextFormat(
            Qt.TextFormat.PlainText
        )
        self.file_label.setWordWrap(True)
        layout.addWidget(self.file_label)

        self.password = QLineEdit()
        self.password.setPlaceholderText(
            "Backup master password"
        )
        self.password.setEchoMode(
            QLineEdit.EchoMode.Password
        )
        layout.addWidget(self.password)

        self.verify_button = QPushButton("Verify Backup")
        self.verify_button.setObjectName("primary")
        self.verify_button.setEnabled(False)
        self.verify_button.clicked.connect(self.verify)
        layout.addWidget(self.verify_button)

        self.status = QLabel("Awaiting backup selection.")
        self.status.setWordWrap(True)
        layout.addWidget(self.status)

        self.count = QLabel("Verified credentials: —")
        layout.addWidget(self.count)

        close = QPushButton("Close")
        close.clicked.connect(self.reject)
        layout.addWidget(close)

    def select_file(self):
        filename, _ = QFileDialog.getOpenFileName(
            self,
            "Select VaultRotate Backup",
            str(Path.home()),
            "VaultRotate Backup (*.vault)",
        )

        if not filename:
            return

        self.path = Path(filename)
        self.file_label.setText(self.path.name)
        self.password.clear()
        self.count.setText("Verified credentials: —")
        self.status.setText("Ready for verification.")
        self.status.setStyleSheet("color: #8b949e;")
        self.verify_button.setEnabled(True)

    def verify(self):
        if self.path is None:
            return

        password = self.password.text()
        self.password.clear()

        if not password:
            self.status.setText(
                "Enter the backup master password."
            )
            self.status.setStyleSheet("color: #f85149;")
            self.count.setText("Verified credentials: —")
            return

        report = verify_backup(self.path, password)

        self.status.setText(report.message)

        color = "#22c55e" if report.valid else "#f85149"

        self.status.setStyleSheet(f"color: {color};")

        self.count.setText(
            f"Verified credentials: {report.credentials}"
            if report.valid
            else "Verified credentials: —"
        )

    def done(self, result):
        self.password.clear()
        self.path = None
        self.count.clear()
        self.status.clear()
        self.file_label.clear()
        super().done(result)
