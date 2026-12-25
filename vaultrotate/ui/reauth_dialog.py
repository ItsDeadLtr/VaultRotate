from time import monotonic

from PySide6.QtWidgets import (
    QDialog,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
)

from vaultrotate.security.reauthentication import reauthenticate
from vaultrotate.ui.theme import STYLESHEET


class ReauthDialog(QDialog):

    def __init__(self, vault, parent=None):
        super().__init__(parent)

        self.vault = vault
        self.failures = 0
        self.retry_after = 0.0

        self.setWindowTitle(
            "Verify Your Identity | VaultRotate"
        )
        self.setMinimumWidth(440)
        self.setStyleSheet(STYLESHEET)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(25, 25, 25, 25)
        layout.setSpacing(15)

        heading = QLabel("Verify Your Identity")
        heading.setObjectName("heading")
        layout.addWidget(heading)

        subtitle = QLabel(
            "Enter your master password to authorize "
            "this sensitive operation."
        )
        subtitle.setWordWrap(True)
        layout.addWidget(subtitle)

        self.password = QLineEdit()
        self.password.setPlaceholderText(
            "Master password"
        )
        self.password.setEchoMode(
            QLineEdit.EchoMode.Password
        )
        self.password.returnPressed.connect(
            self.authenticate
        )

        layout.addWidget(self.password)

        self.status = QLabel("")
        self.status.setWordWrap(True)
        self.status.setStyleSheet("color: #f85149;")
        layout.addWidget(self.status)

        authenticate_button = QPushButton(
            "Authenticate"
        )
        authenticate_button.setObjectName("primary")
        authenticate_button.clicked.connect(
            self.authenticate
        )

        layout.addWidget(authenticate_button)

        cancel = QPushButton("Cancel")
        cancel.clicked.connect(self.reject)
        layout.addWidget(cancel)

    def authenticate(self):
        if not self.vault.is_unlocked:
            self.reject()
            return

        if monotonic() < self.retry_after:
            self.status.setText(
                "Wait before trying again."
            )
            return

        password = self.password.text()
        self.password.clear()

        if not password:
            self.status.setText(
                "Enter your master password."
            )
            return

        authenticated = reauthenticate(
            self.vault,
            password,
        )

        del password

        if authenticated and self.vault.is_unlocked:
            self.accept()
            return

        self.failures += 1

        delay = min(2 ** self.failures, 30)
        self.retry_after = monotonic() + delay

        self.status.setText(
            f"Authentication failed. "
            f"Try again in {delay} seconds."
        )

    def done(self, result):
        self.password.clear()
        self.status.clear()
        super().done(result)
