from PySide6.QtWidgets import (
    QDialog,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
)

from vaultrotate.ui.components import brand_header
from vaultrotate.ui.theme import DANGER, STYLESHEET


class VaultDialog(QDialog):

    def __init__(self, vault, parent=None, *, test_mode=False):
        super().__init__(parent)

        self.vault = vault
        self.creating = not vault.is_initialized

        self.setWindowTitle("VaultRotate by DeadLtr_" + (" | DISPOSABLE TEST VAULT" if test_mode else ""))
        self.setFixedWidth(460)
        self.setStyleSheet(STYLESHEET)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(30, 30, 30, 30)
        layout.setSpacing(10)

        layout.addLayout(brand_header(52))
        layout.addSpacing(16)

        heading = QLabel(
            "Create your secure vault"
            if self.creating
            else "Unlock your secure vault"
        )
        heading.setObjectName("heading")
        heading.setWordWrap(True)
        layout.addWidget(heading)
        description = QLabel(
            "Choose a master password to protect your local credentials."
            if self.creating
            else "Enter your master password to access your encrypted credentials."
        )
        description.setObjectName("subtitle")
        description.setWordWrap(True)
        layout.addWidget(description)
        if test_mode:
            notice = QLabel(
                "Disposable test vault. Enter only synthetic credentials. "
                "The temporary vault is removed on normal exit; exports and backups "
                "saved elsewhere are not removed."
            )
            notice.setObjectName("subtitle")
            notice.setWordWrap(True)
            layout.addWidget(notice)
        layout.addSpacing(8)
        layout.addWidget(QLabel("Master password"))

        self.password = QLineEdit()
        self.password.setPlaceholderText("Enter master password")
        self.password.setAccessibleName("Master password")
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

        self.confirm.setAccessibleName("Confirm master password")
        if self.creating:
            layout.addWidget(QLabel("Confirm master password"))
            layout.addWidget(self.confirm)
            hint = QLabel("At least 16 characters.")
            hint.setObjectName("subtitle")
            layout.addWidget(hint)
        else:
            self.confirm.hide()

        self.error = QLabel("")
        self.error.setWordWrap(True)
        self.error.setStyleSheet(f"color: {DANGER};")
        layout.addWidget(self.error)

        self.submit = QPushButton(
            "Create Encrypted Vault"
            if self.creating
            else "Unlock Vault"
        )

        self.submit.setObjectName("primary")
        self.submit.setDefault(True)
        self.submit.clicked.connect(self.authenticate)

        layout.addWidget(self.submit)

        footer = QLabel(
            "AES-256-GCM | Argon2id | Local storage"
        )
        footer.setObjectName("subtitle")
        footer.setWordWrap(True)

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
