from vaultrotate.security.remediation import recommend_action
from vaultrotate.ui.network_consent import confirm_breach_scan
from PySide6.QtWidgets import QCheckBox, QMessageBox
from PySide6.QtWidgets import QProgressBar

from vaultrotate.ui.scan_worker import ScanWorker
from vaultrotate.storage.inventory import list_accounts
from vaultrotate.storage.credentials import CredentialStore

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



class SecurityDashboard(QWidget):

    def __init__(self, vault=None, parent=None):
        super().__init__(parent)

        self.vault = vault
        self.report = None
        self.metrics = {}
        self.worker = None
        self.accept_scan_results = False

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

        self.scan_button = QPushButton("Run Security Scan")
        self.scan_button.setObjectName("primary")
        self.scan_button.clicked.connect(self.scan)

        self.cancel_button = QPushButton("Cancel Scan")
        self.cancel_button.setEnabled(False)
        self.cancel_button.clicked.connect(self.cancel_scan)

        toolbar.addWidget(self.scan_button)
        toolbar.addWidget(self.cancel_button)
        toolbar.addStretch()

        layout.addLayout(toolbar)

        self.online_scan = QCheckBox("Include online breach detection (HIBP)")
        self.online_scan.setChecked(False)
        layout.addWidget(self.online_scan)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(True)
        self.progress_bar.hide()

        layout.addWidget(self.progress_bar)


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

        self.table = QTableWidget(0, 7)

        self.table.setHorizontalHeaderLabels([
            "Account",
            "Username",
            "Strength",
            "Reused",
            "Breach Status",
            "Risk",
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
            "Strength and reuse analysis are local. "
            "Optional breach scanning uses HIBP hash-prefix queries."
        )
        privacy.setWordWrap(True)
        privacy.setStyleSheet("color: #8b949e;")
        layout.addWidget(privacy)

    def scan(self):
        if self.worker is not None:
            return

        if self.vault is None or not self.vault.is_unlocked:
            return

        include_breach = self.online_scan.isChecked()
        self.clear()
        self.online_scan.setChecked(include_breach)
        if include_breach and not confirm_breach_scan(self):
            return
        if self.vault is None or not self.vault.is_unlocked:
            return

        credentials = []

        try:
            store = CredentialStore(self.vault)

            for account in list_accounts(self.vault):
                credential = store.get(account.id)

                if credential is None:
                    raise RuntimeError(
                        "Credential unavailable."
                    )

                credentials.append(credential)

        except Exception:
            credentials.clear()
            self.status.setText(
                "Unable to prepare security scan."
            )
            return

        if not self.vault.is_unlocked:
            credentials.clear()
            return

        self.accept_scan_results = True

        self.scan_button.setEnabled(False)
        self.cancel_button.setEnabled(True)

        self.progress_bar.setRange(
            0, max(len(credentials), 1)
        )
        self.progress_bar.setValue(0)
        self.progress_bar.show()

        self.status.setText(
            "Analyzing credentials..."
        )

        self.worker = ScanWorker(
            credentials,
            include_breach=include_breach,
            parent=self,
        )

        credentials.clear()

        self.worker.progress.connect(
            self.update_scan_progress
        )

        self.worker.completed.connect(
            self.scan_completed
        )

        self.worker.failed.connect(
            self.scan_failed
        )

        self.worker.cancelled.connect(
            self.scan_cancelled
        )

        self.worker.finished.connect(
            self.worker_finished
        )

        self.worker.start()

    def update_scan_progress(self, current, total):
        if not self.accept_scan_results:
            return

        if self.vault is None or not self.vault.is_unlocked:
            return

        self.progress_bar.setRange(0, max(total, 1))
        self.progress_bar.setValue(current)

        self.status.setText(
            f"Analyzed {current} of {total} accounts."
        )

    def scan_completed(self, report):
        if not self.accept_scan_results:
            return

        if self.vault is None or not self.vault.is_unlocked:
            return

        self.report = report

        values = {
            "total": report.total_accounts,
            "weak": report.weak_accounts,
            "reused": report.reused_accounts,
            "compromised": report.compromised_accounts if report.breach_checked else "—",
            "rotation": report.rotation_required,
            "unchecked": report.breach_unknown,
        }

        for key, value in values.items():
            self.metrics[key].setText(str(value))

        self.progress_bar.setValue(
            self.progress_bar.maximum()
        )

        timestamp = report.scanned_at.astimezone()

        self.status.setText(
            "Security scan completed: "
            + timestamp.strftime("%Y-%m-%d %H:%M:%S")
        )

        self.render_accounts()

    def scan_failed(self, message):
        if self.accept_scan_results:
            self.status.setText(message)
            self.progress_bar.hide()

    def scan_cancelled(self):
        self.progress_bar.hide()

    def cancel_scan(self):
        self.accept_scan_results = False

        if self.worker is not None:
            self.worker.cancel()

            self.cancel_button.setEnabled(False)

            self.status.setText(
                "Cancelling security scan..."
            )

    def worker_finished(self):
        worker = self.worker

        if worker is not None:
            worker.wait()
            worker.deleteLater()

        self.worker = None

        self.scan_button.setEnabled(True)
        self.cancel_button.setEnabled(False)

        if not self.accept_scan_results:
            self.progress_bar.hide()

            if self.status.text() == "Cancelling security scan...":
                self.status.setText(
                    "Security scan cancelled."
                )

        self.accept_scan_results = False

    def shutdown_scan(self):
        self.accept_scan_results = False

        if self.worker is not None:
            self.worker.cancel()
            self.worker.wait()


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
                -recommend_action(account).risk_score,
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

            recommendation = recommend_action(account)

            values = (
                account.name,
                account.username,
                strength,
                "Yes" if account.reused else "No",
                breach,
                f"{recommendation.risk_score}/100 - {recommendation.risk_level.value}",
                recommendation.action.value,
            )

            for column, value in enumerate(values):
                item = QTableWidgetItem(value)

                item.setData(
                    Qt.ItemDataRole.UserRole,
                    account.id,
                )

                self.table.setItem(row, column, item)

    def clear(self):
        self.online_scan.setChecked(False)
        self.accept_scan_results = False

        if self.worker is not None:
            self.worker.cancel()

        self.report = None

        self.table.clearContents()
        self.table.setRowCount(0)

        for value in self.metrics.values():
            value.setText("—")

        self.filter.setCurrentIndex(0)

        self.progress_bar.setValue(0)
        self.progress_bar.hide()

        self.cancel_button.setEnabled(False)

        self.status.setText(
            "Run a local security scan to begin."
        )


    def set_vault(self, vault):
        self.clear()
        self.vault = vault
