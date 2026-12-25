from PySide6.QtWidgets import (
    QDialog,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
)

from vaultrotate.ui.theme import STYLESHEET


class VaultDialog(QDialog):

    def __init__(self, vault, parent=None):
        super().__init__(parent)

        self.vault = vault
        self.creating = not vault.is_initialized

        self.setWindowTitle("VaultRotate by DeadLtr_")
        self.setFixedWidth(440)
        self.setStyleSheet(STYLESHEET)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(30, 30, 30, 30)
        layout.setSpacing(15)

        title = QLabel("VaultRotate")
        title.setStyleSheet(
            "font-size: 30px;"
            "font-weight: bold;"
            "color: #22c55e;"
        )

        author = QLabel("by DeadLtr_")

        heading = QLabel(
            "Create your secure vault"
            if self.creating
            else "Unlock your secure vault"
        )

        heading.setStyleSheet(
            "font-size: 20px; font-weight: bold;"
        )

        layout.addWidget(title)
        layout.addWidget(author)
        layout.addSpacing(15)
        layout.addWidget(heading)

        self.password = QLineEdit()
        self.password.setPlaceholderText("Master password")
        self.password.setEchoMode(
            QLineEdit.EchoMode.Password
        )

        layout.addWidget(self.password)

        self.confirm = QLineEdit()
        self.confirm.setPlaceholderText(
            "Confirm master password"
        )
        self.confirm.setEchoMode(
            QLineEdit.EchoMode.Password
        )

        if self.creating:
            layout.addWidget(self.confirm)
            layout.addWidget(
                QLabel("Minimum 16 characters.")
            )
        else:
            self.confirm.hide()

        self.error = QLabel("")
        self.error.setWordWrap(True)
        self.error.setStyleSheet("color: #f85149;")
        layout.addWidget(self.error)

        self.submit = QPushButton(
            "Create Encrypted Vault"
            if self.creating
            else "Unlock Vault"
        )

        self.submit.setObjectName("primary")
        self.submit.clicked.connect(self.authenticate)

        layout.addWidget(self.submit)

        footer = QLabel(
            "AES-256-GCM | Argon2id | Local storage"
        )
        footer.setStyleSheet(
            "color: #8b949e; font-size: 11px;"
        )

        layout.addWidget(footer)

        self.password.setFocus()

    def authenticate(self):
        password = self.password.text()

        try:
            if self.creating:
                if password != self.confirm.text():
                    self.error.setText(
                        "Passwords do not match."
                    )
                    return

                self.vault.create(password)

            else:
                if not self.vault.unlock(password):
                    self.error.setText(
                        "Incorrect master password."
                    )
                    return

        except ValueError as error:
            self.error.setText(str(error))
            return

        except Exception:
            self.error.setText(
                "Unable to access the vault."
            )
            return

        self.password.clear()
        self.confirm.clear()
        self.accept()

    def done(self, result):
        self.password.clear()
        self.confirm.clear()
        super().done(result)
