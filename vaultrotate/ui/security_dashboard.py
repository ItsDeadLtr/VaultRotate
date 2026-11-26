from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QWidget,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QHBoxLayout,
    QGridLayout,
    QFrame,
    QComboBox,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QAbstractItemView,
)

from vaultrotate.security.security_analysis import analyze_vault


class SecurityDashboard(QWidget):

    def __init__(self, vault=None, parent=None):
        super().__init__(parent)

        self.vault = vault
        self.report = None
        self.metrics = {}

        layout = QVBoxLayout(self)
        layout.setContentsMargins(25, 25, 25, 25)
        layout.setSpacing(15)

        heading = QLabel("Security Overview")
        heading.setObjectName("heading")
        layout.addWidget(heading)

        subtitle = QLabel(
            "Password security intelligence and remediation"
        )
        subtitle.setObjectName("subtitle")
        layout.addWidget(subtitle)

        toolbar = QHBoxLayout()

        scan_button = QPushButton("Run Security Scan")
        scan_button.setObjectName("primary")
        scan_button.clicked.connect(self.scan)

        toolbar.addWidget(scan_button)
        toolbar.addStretch()

        layout.addLayout(toolbar)

        grid = QGridLayout()
        grid.setSpacing(12)

        definitions = [
            ("total", "Total Accounts", "#e6edf3"),
            ("weak", "Weak Passwords", "#f97316"),
            ("reused", "Reused Passwords", "#d29922"),
            ("compromised", "Compromised", "#f85149"),
            ("rotation", "Need Rotation", "#f85149"),
            ("unchecked", "Breach Unchecked", "#8b949e"),
        ]

        for index, (key, title, color) in enumerate(
            definitions
        ):
            card = QFrame()

            card.setStyleSheet(
                "QFrame {"
                "background-color: #161b22;"
                "border: 1px solid #30363d;"
                "border-radius: 10px;"
                "}"
            )

            card_layout = QVBoxLayout(card)
            card_layout.setContentsMargins(
                18, 15, 18, 15
            )

            label = QLabel(title)
            label.setStyleSheet(
                "color: #8b949e; border: none;"
            )

            value = QLabel("—")
            value.setStyleSheet(
                f"color: {color};"
                "font-size: 30px;"
                "font-weight: bold;"
                "border: none;"
            )

            card_layout.addWidget(label)
            card_layout.addWidget(value)

            self.metrics[key] = value

            grid.addWidget(
                card,
                index // 3,
                index % 3,
            )

        layout.addLayout(grid)

        findings = QHBoxLayout()
        findings.addWidget(QLabel("Account Findings"))
        findings.addStretch()

        self.filter = QComboBox()
        self.filter.addItems([
            "All Accounts",
            "Weak Passwords",
            "Reused Passwords",
            "Compromised Passwords",
            "Needs Rotation",
            "Breach Unchecked",
            "Strength Unchecked",
        ])

        self.filter.currentTextChanged.connect(
            self.render_accounts
        )

        findings.addWidget(self.filter)
        layout.addLayout(findings)

        self.table = QTableWidget(0, 6)

        self.table.setHorizontalHeaderLabels([
            "Account",
            "Username",
            "Strength",
            "Reused",
            "Breach Status",
            "Action",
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

        self.status = QLabel(
            "Run a local security scan to begin."
        )
        self.status.setWordWrap(True)
        layout.addWidget(self.status)

        privacy = QLabel(
            "Local analysis only. Online breach scanning "
            "will be enabled in a future update."
        )
        privacy.setWordWrap(True)
        privacy.setStyleSheet("color: #8b949e;")
        layout.addWidget(privacy)

    def scan(self):
        self.clear()

        if self.vault is None or not self.vault.is_unlocked:
            return

        try:
            report = analyze_vault(
                self.vault,
                include_breach=False,
            )

        except Exception:
            self.status.setText(
                "Unable to complete security analysis."
            )
            return

        if self.vault is None or not self.vault.is_unlocked:
            return

        self.report = report

        values = {
            "total": report.total_accounts,
            "weak": report.weak_accounts,
            "reused": report.reused_accounts,
            "compromised": "—",
            "rotation": report.rotation_required,
            "unchecked": report.breach_unknown,
        }

        for key, value in values.items():
            self.metrics[key].setText(str(value))

        timestamp = report.scanned_at.astimezone()

        self.status.setText(
            "Local security scan completed: "
            + timestamp.strftime("%Y-%m-%d %H:%M:%S")
        )

        self.render_accounts()

    def render_accounts(self, *_):
        self.table.clearContents()
        self.table.setRowCount(0)

        if self.vault is None or not self.vault.is_unlocked:
            return

        if self.report is None:
            return

        selected = self.filter.currentText()
        accounts = []

        for account in self.report.accounts:

            if selected == "Weak Passwords":
                if not account.weak:
                    continue

            elif selected == "Reused Passwords":
                if not account.reused:
                    continue

            elif selected == "Compromised Passwords":
                if not account.compromised:
                    continue

            elif selected == "Needs Rotation":
                if not account.needs_rotation:
                    continue

            elif selected == "Breach Unchecked":
                if (
                    account.breach is not None
                    and account.breach.status.value
                    != "Unknown"
                ):
                    continue

            elif selected == "Strength Unchecked":
                if not account.strength.analysis_limited:
                    continue

            accounts.append(account)

        accounts.sort(
            key=lambda account: (
                not account.compromised,
                not account.reused,
                not account.weak,
                account.name.casefold(),
            )
        )

        self.table.setRowCount(len(accounts))

        for row, account in enumerate(accounts):

            strength = (
                "Unchecked"
                if account.strength.analysis_limited
                else account.strength.strength.value
            )

            breach = (
                "Unchecked"
                if account.breach is None
                else account.breach.status.value
            )

            if account.needs_rotation:
                action = "Rotate"
            else:
                action = "Review"

            values = (
                account.name,
                account.username,
                strength,
                "Yes" if account.reused else "No",
                breach,
                action,
            )

            for column, value in enumerate(values):
                item = QTableWidgetItem(value)

                item.setData(
                    Qt.ItemDataRole.UserRole,
                    account.id,
                )

                self.table.setItem(row, column, item)

    def clear(self):
        self.report = None

        self.table.clearContents()
        self.table.setRowCount(0)

        for value in self.metrics.values():
            value.setText("—")

        self.filter.setCurrentIndex(0)

        self.status.setText(
            "Run a local security scan to begin."
        )

    def set_vault(self, vault):
        self.clear()
        self.vault = vault
