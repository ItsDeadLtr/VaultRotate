from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QFileDialog,
    QFormLayout,
    QMessageBox,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QAbstractItemView,
)

from vaultrotate.core.csv_parser import parse_csv
from vaultrotate.core.import_analyzer import analyze_import
from vaultrotate.core.import_policy import ImportDecision
from vaultrotate.storage.inventory import list_accounts
from vaultrotate.storage.credentials import CredentialStore
from vaultrotate.storage.importer import (
    import_credentials,
    ImportBlockedError,
)
from vaultrotate.ui.theme import STYLESHEET


class ImportDialog(QDialog):

    def __init__(self, vault, parent=None):
        super().__init__(parent)

        self.vault = vault
        self.rows = ()
        self.plan = None

        self.setWindowTitle(
            "Import Credentials | VaultRotate"
        )
        self.resize(760, 620)
        self.setStyleSheet(STYLESHEET)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(25, 25, 25, 25)
        layout.setSpacing(15)

        heading = QLabel("Import Credentials")
        heading.setObjectName("heading")
        layout.addWidget(heading)

        subtitle = QLabel(
            "Review credentials before encrypted import."
        )
        subtitle.setObjectName("subtitle")
        layout.addWidget(subtitle)

        select = QPushButton("Select CSV File")
        select.clicked.connect(self.select_file)
        layout.addWidget(select)

        self.file_label = QLabel("No file selected")
        self.file_label.setTextFormat(
            Qt.TextFormat.PlainText
        )
        self.file_label.setWordWrap(True)
        layout.addWidget(self.file_label)

        form = QFormLayout()

        self.total = QLabel("0")
        self.valid = QLabel("0")
        self.duplicates = QLabel("0")
        self.conflicts = QLabel("0")
        self.invalid = QLabel("0")

        self.valid.setStyleSheet("color: #22c55e;")
        self.duplicates.setStyleSheet("color: #d29922;")
        self.conflicts.setStyleSheet("color: #f85149;")
        self.invalid.setStyleSheet("color: #f85149;")

        form.addRow("Total records", self.total)
        form.addRow("New credentials", self.valid)
        form.addRow("Duplicates", self.duplicates)
        form.addRow("Conflicts", self.conflicts)
        form.addRow("Invalid records", self.invalid)

        layout.addLayout(form)

        self.table = QTableWidget(0, 3)

        self.table.setHorizontalHeaderLabels(
            ["Record", "Account", "Decision"]
        )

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

        layout.addWidget(self.table)

        self.status = QLabel(
            "Select a CSV file to begin."
        )
        self.status.setWordWrap(True)
        layout.addWidget(self.status)

        self.import_button = QPushButton(
            "Import Credentials"
        )
        self.import_button.setObjectName("primary")
        self.import_button.setEnabled(False)
        self.import_button.clicked.connect(
            self.confirm_import
        )

        layout.addWidget(self.import_button)

        close = QPushButton("Close")
        close.clicked.connect(self.reject)
        layout.addWidget(close)

    def clear_preview(self):
        self.rows = ()
        self.plan = None

        self.table.clearContents()
        self.table.setRowCount(0)

        for label in (
            self.total,
            self.valid,
            self.duplicates,
            self.conflicts,
            self.invalid,
        ):
            label.setText("0")

        self.import_button.setEnabled(False)
        self.import_button.setText(
            "Import Credentials"
        )

    def select_file(self):
        if not self.vault.is_unlocked:
            return

        filename, _ = QFileDialog.getOpenFileName(
            self,
            "Select Google Password Manager CSV",
            "",
            "CSV Files (*.csv)",
        )

        if not filename:
            return

        if not self.vault.is_unlocked:
            return

        self.clear_preview()

        path = Path(filename)
        self.file_label.setText(path.name)

        try:
            rows = parse_csv(path)

            store = CredentialStore(self.vault)

            existing = []

            for account in list_accounts(self.vault):
                credential = store.get(account.id)

                if credential is None:
                    raise RuntimeError(
                        "Existing credential unavailable."
                    )

                existing.append(credential)

            plan = analyze_import(
                rows,
                existing,
            )

            if not self.vault.is_unlocked:
                return

            self.rows = rows
            self.plan = plan

        except Exception:
            self.clear_preview()
            self.status.setText(
                "Unable to analyze the selected CSV."
            )
            return

        self.render_plan()

    def render_plan(self):
        if self.plan is None:
            return

        counts = self.plan.counts

        self.total.setText(
            str(self.plan.total)
        )

        self.valid.setText(
            str(counts[ImportDecision.NEW])
        )

        self.duplicates.setText(
            str(counts[ImportDecision.DUPLICATE])
        )

        self.conflicts.setText(
            str(counts[ImportDecision.CONFLICT])
        )

        self.invalid.setText(
            str(counts[ImportDecision.INVALID])
        )

        self.table.setRowCount(
            self.plan.total
        )

        for index, account in enumerate(
            self.plan.accounts
        ):
            values = (
                str(account.row_number),
                account.name,
                account.decision.value.title(),
            )

            for column, value in enumerate(values):
                item = QTableWidgetItem(value)

                self.table.setItem(
                    index,
                    column,
                    item,
                )

        if self.plan.needs_review:
            self.status.setText(
                "Import blocked. Resolve conflicting "
                "or invalid records before continuing."
            )

        elif not self.plan.eligible:
            self.status.setText(
                "No new credentials are eligible."
            )

        else:
            self.status.setText(
                "Review the import plan before continuing."
            )

        self.import_button.setText(
            f"Import {len(self.plan.eligible)} Credentials"
        )

        self.import_button.setEnabled(
            self.plan.can_proceed
            and self.vault.is_unlocked
        )

    def confirm_import(self):
        if not self.vault.is_unlocked:
            return

        if self.plan is None:
            return

        if not self.plan.can_proceed:
            return

        rows = self.rows
        count = len(self.plan.eligible)

        answer = QMessageBox.question(
            self,
            "Confirm Credential Import",
            f"Import {count} new credentials into "
            "your encrypted vault?\n\n"
            "Existing credentials will not be overwritten.",
            QMessageBox.StandardButton.Yes
            | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )

        if answer != QMessageBox.StandardButton.Yes:
            return

        if not self.vault.is_unlocked:
            return

        if self.plan is None or self.rows is not rows:
            return

        try:
            result = import_credentials(
                self.vault,
                rows,
            )

        except ImportBlockedError:
            self.clear_preview()
            self.status.setText(
                "Import blocked. Select the CSV again "
                "to review current conflicts."
            )
            return

        except Exception:
            self.clear_preview()
            self.status.setText(
                "Import failed. No partial import "
                "should have been committed."
            )
            return

        self.clear_preview()
        del rows

        QMessageBox.information(
            self,
            "Import Complete",
            f"Imported: {result.imported}\n"
            f"Duplicates skipped: {result.skipped}",
        )

        self.accept()

    def done(self, result):
        self.clear_preview()
        self.file_label.clear()
        self.status.clear()
        super().done(result)
