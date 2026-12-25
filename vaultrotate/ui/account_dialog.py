from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
)

from vaultrotate.core.csv_validator import valid_url
from vaultrotate.core.models import Credential
from vaultrotate.security.password_generator import (
    generate_password,
)
from vaultrotate.storage.credentials import CredentialStore
from vaultrotate.ui.theme import STYLESHEET


class AccountDialog(QDialog):

    def __init__(self, vault, parent=None, credential=None):
        super().__init__(parent)

        self.vault = vault
        self.credential = credential
        self.setWindowTitle("Edit Account | VaultRotate" if credential is not None else "Add Account | VaultRotate")
        self.setMinimumWidth(500)
        self.setStyleSheet(STYLESHEET)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(25, 25, 25, 25)
        layout.setSpacing(15)

        heading = QLabel("Edit Account" if credential is not None else "Add Account")
        heading.setObjectName("heading")
        layout.addWidget(heading)

        subtitle = QLabel(
            "Update your encrypted local account record."
            if credential is not None
            else "Create an encrypted local account record."
        )
        subtitle.setObjectName("subtitle")
        layout.addWidget(subtitle)

        form = QFormLayout()
        form.setHorizontalSpacing(12)
        form.setVerticalSpacing(10)
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)

        self.name = QLineEdit()
        self.name.setPlaceholderText("Example Account")

        self.url = QLineEdit()
        self.url.setPlaceholderText(
            "https://example.invalid"
        )

        self.username = QLineEdit()
        self.username.setPlaceholderText(
            "Username or email"
        )

        self.password = QLineEdit()
        self.password.setAccessibleName("Account password")
        self.password.setEchoMode(
            QLineEdit.EchoMode.Password
        )

        self.notes = QPlainTextEdit()
        self.notes.setPlaceholderText("Optional notes")
        self.notes.setMinimumHeight(64)
        self.notes.setMaximumHeight(90)

        form.addRow("Account name", self.name)
        form.addRow("Website URL", self.url)
        form.addRow("Username", self.username)
        form.addRow("Password", self.password)
        form.addRow("Notes", self.notes)

        layout.addLayout(form)
        if credential is not None:
            self.name.setText(credential.name)
            self.url.setText(credential.url)
            self.username.setText(credential.username)
            self.notes.setPlainText(credential.notes.get_secret_value())
            self.password.setPlaceholderText("Leave blank to keep existing password")

        generator = QHBoxLayout()

        self.length = QSpinBox()
        self.length.setRange(16, 128)
        self.length.setValue(32)
        self.length.setFixedWidth(88)

        generator.addWidget(QLabel("Password length"))
        generator.addWidget(self.length)

        generate = QPushButton("Generate Password")
        generate.clicked.connect(self.generate)

        generator.addStretch()
        generator.addWidget(generate)
        layout.addLayout(generator)

        self.reveal = QPushButton("Show Password")
        self.reveal.setCheckable(True)
        self.reveal.toggled.connect(
            self.toggle_password
        )
        layout.addWidget(self.reveal)

        self.error = QLabel("")
        self.error.setWordWrap(True)
        self.error.setStyleSheet("color: #f85149;")
        layout.addWidget(self.error)

        buttons = QHBoxLayout()

        cancel = QPushButton("Cancel")
        cancel.clicked.connect(self.reject)

        save = QPushButton("Save Account")
        save.setObjectName("primary")
        save.clicked.connect(self.save_account)

        buttons.addStretch()
        buttons.addWidget(cancel)
        buttons.addWidget(save)

        layout.addLayout(buttons)

    def generate(self):
        self.password.setText(
            generate_password(self.length.value())
        )

    def toggle_password(self, checked):
        self.password.setEchoMode(
            QLineEdit.EchoMode.Normal
            if checked
            else QLineEdit.EchoMode.Password
        )

        self.reveal.setText(
            "Hide Password"
            if checked
            else "Show Password"
        )

    def save_account(self):
        if not self.vault.is_unlocked:
            self.error.setText("The vault is locked.")
            return

        name = self.name.text().strip()
        url = self.url.text().strip()

        if not name:
            self.error.setText("Account name is required.")
            return

        if not valid_url(url):
            self.error.setText("Enter a valid website URL.")
            return

        if not self.password.text() and self.credential is None:
            self.error.setText("Password is required.")
            return

        try:
            credential = Credential(
                name=name,
                url=url,
                username=self.username.text(),
                password=self.password.text(),
                notes=self.notes.toPlainText(),
            )

            store = CredentialStore(self.vault)
            if self.credential is None:
                store.add(credential)
            else:
                updated = self.credential.model_copy(update={
                    "name": credential.name,
                    "url": credential.url,
                    "username": credential.username,
                    "password": credential.password if self.password.text() else self.credential.password,
                    "notes": credential.notes,
                })
                store.update(updated)

        except Exception:
            self.error.setText(
                "Unable to save the account securely."
            )
            return

        self.accept()

    def done(self, result):
        self.credential = None
        self.password.clear()
        self.notes.clear()
        self.username.clear()
        self.name.clear()
        self.url.clear()
        super().done(result)
