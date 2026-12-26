from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from vaultrotate.storage.credentials import CredentialStore
from vaultrotate.storage.inventory import list_accounts
from vaultrotate.ui.account_dialog import AccountDialog
from vaultrotate.ui.components import polish_table
from vaultrotate.ui.import_dialog import ImportDialog


class AccountsPage(QWidget):
    changed = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)

        self.vault = None
        self.records = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 22, 24, 20)
        layout.setSpacing(12)

        heading = QLabel("Accounts")
        heading.setObjectName("heading")

        subtitle = QLabel(
            "Manage your encrypted credential inventory."
        )
        subtitle.setObjectName("subtitle")

        layout.addWidget(heading)
        layout.addWidget(subtitle)

        toolbar = QHBoxLayout()

        self.search = QLineEdit()
        self.search.setPlaceholderText("Search by website, URL or username")
        self.search.setAccessibleName("Search accounts")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self.refresh)

        toolbar.addWidget(self.search, 1)

        refresh_button = QPushButton("Refresh")
        refresh_button.clicked.connect(self.reload)

        toolbar.addWidget(refresh_button)

        add_button = QPushButton("Add Account")
        add_button.setObjectName("primary")
        add_button.clicked.connect(self.add_account)
        import_button = QPushButton("Import CSV")
        import_button.clicked.connect(self.open_import_dialog)
        toolbar.addWidget(import_button)
        toolbar.addWidget(add_button)

        layout.addLayout(toolbar)

        self.summary = QLabel("0 accounts")
        self.summary.setObjectName("subtitle")
        layout.addWidget(self.summary)

        self.table = QTableWidget()
        self.table.setColumnCount(4)

        self.table.setHorizontalHeaderLabels([
            "Website",
            "URL",
            "Username",
            "Password",
        ])

        self.table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )

        self.table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )

        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)

        polish_table(self.table)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Fixed)
        self.table.setColumnWidth(3, 125)

        layout.addWidget(self.table, 1)
        actions = QHBoxLayout()
        edit_button = QPushButton("Edit Account")
        edit_button.clicked.connect(self.edit_account)
        delete_button = QPushButton("Delete Account")
        delete_button.setObjectName("danger")
        delete_button.clicked.connect(self.delete_account)
        actions.addWidget(delete_button)
        actions.addStretch()
        actions.addWidget(edit_button)
        layout.addLayout(actions)

        footer = QLabel(
            "AES-256-GCM | Local encrypted storage"
        )
        footer.setObjectName("subtitle")

        layout.addWidget(footer)

    def set_vault(self, vault):
        self.vault = vault
        self.reload()

    def reload(self):
        self.clear()

        if self.vault is None:
            return

        if not self.vault.is_unlocked:
            self.summary.setText("Vault locked")
            return

        try:
            self.records = list_accounts(self.vault)
        except Exception:
            self.summary.setText(
                "Unable to load account inventory"
            )
            return

        self.refresh()

    def clear(self):
        self.records = []
        self.table.clearContents()
        self.table.setRowCount(0)
        self.search.clear()
        self.summary.setText("0 accounts")

    def refresh(self, *_):
        if self.vault is None:
            return

        if not self.vault.is_unlocked:
            self.records = []
            self.table.clearContents()
            self.table.setRowCount(0)
            self.summary.setText("Vault locked")
            return

        query = self.search.text().casefold()

        records = [
            record for record in self.records
            if query in " ".join([
                record.name,
                record.url,
                record.username,
            ]).casefold()
        ]

        self.table.setRowCount(len(records))

        for row, record in enumerate(records):
            values = [
                record.name,
                record.url,
                record.username,
                "••••••••••••",
            ]

            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                item.setData(Qt.ItemDataRole.UserRole, record.id)

                if column == 3:
                    item.setTextAlignment(
                        Qt.AlignmentFlag.AlignCenter
                    )

                self.table.setItem(row, column, item)

        self.summary.setText(
            f"{len(records)} of {len(self.records)} accounts"
        )


    def add_account(self):
        if self.vault is None:
            return

        if not self.vault.is_unlocked:
            return

        dialog = AccountDialog(self.vault, self)
        dialog.exec()
        self.reload()
        self.changed.emit()


    def selected_account_id(self):
        rows = self.table.selectionModel().selectedRows()
        if not rows:
            return None
        item = self.table.item(rows[0].row(), 0)
        return item.data(Qt.ItemDataRole.UserRole) if item else None

    def edit_account(self):
        if self.vault is None or not self.vault.is_unlocked:
            return
        account_id = self.selected_account_id()
        if account_id is None:
            QMessageBox.information(self, "VaultRotate", "Select an account first.")
            return
        try:
            credential = CredentialStore(self.vault).get(account_id)
            if credential is not None:
                dialog = AccountDialog(self.vault, self, credential=credential)
                del credential
                dialog.exec()
                dialog.deleteLater()
        except Exception:
            QMessageBox.warning(self, "VaultRotate", "Unable to edit account.")
        self.reload()
        self.changed.emit()

    def delete_account(self):
        if self.vault is None or not self.vault.is_unlocked:
            return
        account_id = self.selected_account_id()
        if account_id is None:
            QMessageBox.information(self, "VaultRotate", "Select an account first.")
            return
        dialog = QMessageBox(self)
        dialog.setWindowTitle("Delete Account")
        dialog.setText("Delete this local record? This cannot be undone.")
        dialog.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        dialog.setDefaultButton(QMessageBox.StandardButton.No)
        result = dialog.exec()
        dialog.deleteLater()
        if result != QMessageBox.StandardButton.Yes or not self.vault.is_unlocked:
            return
        try:
            CredentialStore(self.vault).delete(account_id)
        except Exception:
            QMessageBox.warning(self, "VaultRotate", "Unable to delete account.")
        self.reload()
        self.changed.emit()

    def open_import_dialog(self):
        if self.vault is None or not self.vault.is_unlocked:
            return
        dialog = ImportDialog(self.vault, self)
        dialog.exec()
        if self.vault.is_unlocked:
            self.reload()
            self.changed.emit()
