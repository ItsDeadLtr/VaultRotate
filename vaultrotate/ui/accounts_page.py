from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QWidget,
    QLabel,
    QVBoxLayout,
    QHBoxLayout,
    QLineEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QAbstractItemView,
)

from vaultrotate.storage.inventory import list_accounts
from vaultrotate.ui.account_dialog import AccountDialog


class AccountsPage(QWidget):

    def __init__(self, parent=None):
        super().__init__(parent)

        self.vault = None
        self.records = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(30, 30, 30, 30)
        layout.setSpacing(15)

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
        self.search.setPlaceholderText("Search accounts...")
        self.search.textChanged.connect(self.refresh)

        toolbar.addWidget(self.search, 1)

        refresh_button = QPushButton("Refresh")
        refresh_button.clicked.connect(self.reload)

        toolbar.addWidget(refresh_button)

        add_button = QPushButton("Add Account")
        add_button.setObjectName("primary")
        add_button.clicked.connect(self.add_account)
        toolbar.addWidget(add_button)

        layout.addLayout(toolbar)

        self.summary = QLabel("0 accounts")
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

        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)

        self.table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )

        layout.addWidget(self.table, 1)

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
