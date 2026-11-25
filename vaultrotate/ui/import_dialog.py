from pathlib import Path

from PySide6.QtWidgets import (
    QDialog,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QFileDialog,
    QFormLayout,
)

from vaultrotate.core.csv_validator import validate_csv
from vaultrotate.ui.theme import STYLESHEET


class ImportDialog(QDialog):

    def __init__(self, parent=None):
        super().__init__(parent)

        self.setWindowTitle(
            "Import Credentials | VaultRotate by DeadLtr_"
        )
        self.setMinimumWidth(500)
        self.setStyleSheet(STYLESHEET)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(25, 25, 25, 25)
        layout.setSpacing(15)

        heading = QLabel("Import Credentials")
        heading.setObjectName("heading")
        layout.addWidget(heading)

        subtitle = QLabel(
            "Google Password Manager CSV validation"
        )
        subtitle.setObjectName("subtitle")
        layout.addWidget(subtitle)

        self.file_label = QLabel("No file selected")
        self.file_label.setWordWrap(True)

        select_button = QPushButton("Select CSV File")
        select_button.clicked.connect(self.select_file)

        layout.addWidget(select_button)
        layout.addWidget(self.file_label)

        form = QFormLayout()

        self.total = QLabel("0")
        self.valid = QLabel("0")
        self.invalid = QLabel("0")
        self.duplicates = QLabel("0")
        self.conflicts = QLabel("0")

        self.valid.setStyleSheet("color: #22c55e;")
        self.invalid.setStyleSheet("color: #f85149;")
        self.duplicates.setStyleSheet("color: #d29922;")

        form.addRow("Total records", self.total)
        form.addRow("Valid records", self.valid)
        form.addRow("Invalid records", self.invalid)
        form.addRow("Duplicates", self.duplicates)

        form.addRow("Conflicting records", self.conflicts)
        layout.addLayout(form)

        self.status = QLabel(
            "Development mode: validation only."
        )
        self.status.setWordWrap(True)
        layout.addWidget(self.status)

        close_button = QPushButton("Close")
        close_button.clicked.connect(self.reject)
        layout.addWidget(close_button)

    def select_file(self):
        filename, _ = QFileDialog.getOpenFileName(
            self,
            "Select Google Password Manager CSV",
            "",
            "CSV Files (*.csv)",
        )

        if not filename:
            return

        self.total.setText("0")
        self.valid.setText("0")
        self.invalid.setText("0")
        self.duplicates.setText("0")
        self.conflicts.setText("0")

        self.file_label.setText(
            Path(filename).name
        )

        try:
            report = validate_csv(Path(filename))

        except Exception:
            self.status.setText(
                "Unable to validate the selected CSV file."
            )
            self.status.setStyleSheet(
                "color: #f85149;"
            )
            return

        self.total.setText(str(report.total))
        self.valid.setText(str(report.valid))
        self.invalid.setText(str(report.invalid))
        self.duplicates.setText(
            str(report.duplicates)
        )

        self.conflicts.setText(str(report.conflicts))
        self.status.setText(
            "Validation complete. "
            "No credentials have been imported."
        )

        self.status.setStyleSheet(
            "color: #22c55e;"
        )
