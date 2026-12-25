from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QFrame,
    QGridLayout,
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

from vaultrotate.core.action_required import (
    ActionRequiredFilter,
    ActionRequiredReport,
)
from vaultrotate.ui.components import metric_card, polish_table, set_metric_value
from vaultrotate.ui.theme import DANGER, TEXT, WARNING


class ActionRequiredPage(QWidget):

    def __init__(self, parent=None):
        super().__init__(parent)

        self._service = None
        self._report = ActionRequiredReport(items=())
        self._load_failed = False
        self._resuming = False

        self._build_ui()
        self.clear()

    def _build_ui(self):

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 22, 24, 20)
        layout.setSpacing(10)

        heading = QLabel("Action Required")
        heading.setObjectName("heading")

        layout.addWidget(heading)

        description = QLabel(
            "Review authentication challenges, restricted "
            "accounts, manual rotation requirements and "
            "recovery actions."
        )

        description.setWordWrap(True)
        description.setObjectName("subtitle")
        layout.addWidget(description)

        metrics = QGridLayout()
        metrics.setSpacing(8)

        self.total_label = self._metric(
            metrics, "Awaiting action", 0, 0
        )

        self.two_factor_label = self._metric(
            metrics, "2FA Required", 0, 1, WARNING
        )

        self.human_verification_label = self._metric(
            metrics, "Human Verification", 0, 2, WARNING
        )

        self.recovery_label = self._metric(
            metrics, "Recovery Required", 0, 3, DANGER
        )

        self.other_label = self._metric(
            metrics, "Other Actions", 1, 0
        )

        self.restricted_label = self._metric(
            metrics, "Restricted Accounts", 1, 1
        )

        self.manual_only_label = self._metric(
            metrics, "Manual Rotation Only", 1, 2, span=2
        )

        for column in range(4):
            metrics.setColumnStretch(column, 1)
        layout.addLayout(metrics)

        controls = QHBoxLayout()

        self.search_input = QLineEdit()

        self.search_input.setPlaceholderText(
            "Search accounts or actions..."
        )

        self.search_input.setAccessibleName("Search action queue")
        self.search_input.setClearButtonEnabled(True)
        controls.addWidget(self.search_input, 1)

        self.filter_combo = QComboBox()
        self.filter_combo.setAccessibleName("Filter action queue")
        self.filter_combo.setSizeAdjustPolicy(
            QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon
        )
        self.filter_combo.setMinimumContentsLength(17)

        for category in ActionRequiredFilter:
            self.filter_combo.addItem(
                category.value,
                category,
            )

        controls.addWidget(self.filter_combo)

        self.refresh_button = QPushButton("Refresh")
        controls.addWidget(self.refresh_button)

        layout.addLayout(controls)

        self.status_label = QLabel()
        self.status_label.setWordWrap(True)
        self.status_label.setObjectName("statusText")
        actions = QHBoxLayout()
        actions.addWidget(self.status_label, 1)

        self.resume_button = QPushButton("Resume Rotation")
        self.resume_button.setObjectName("primary")
        self.resume_button.setEnabled(False)
        actions.addWidget(self.resume_button)
        layout.addLayout(actions)

        self.table = QTableWidget()
        self.table.setColumnCount(9)

        self.table.setHorizontalHeaderLabels([
            "Account",
            "Website",
            "Username",
            "Challenge",
            "Category",
            "Stage",
            "Action",
            "Account Type",
            "Restriction Reason",
        ])

        self.table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )

        self.table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )

        self.table.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )

        self.table.setAlternatingRowColors(True)
        self.table.setSortingEnabled(True)
        self.table.verticalHeader().setVisible(False)

        header = self.table.horizontalHeader()

        header.setSectionResizeMode(
            QHeaderView.ResizeMode.Interactive
        )

        polish_table(self.table)
        for column, width in enumerate((145, 185, 145, 170, 155, 145, 175, 145, 250)):
            self.table.setColumnWidth(column, width)
        # Keep account/category/action visible first; logical column indices
        # and row IDs remain unchanged for selection, sorting and resumption.
        for visual, logical in enumerate((0, 4, 6, 3, 1, 2, 5, 7, 8)):
            header.moveSection(header.visualIndex(logical), visual)
        header.setSectionsMovable(True)
        header.setStretchLastSection(True)

        layout.addWidget(self.table, 1)

        notice = QLabel(
            "Restricted accounts cannot be accessed or "
            "rotated automatically. Change their passwords "
            "manually through the service's official website. "
            "An automation restriction does not necessarily "
            "mean a password is compromised. "
            "Resumption never bypasses CAPTCHA or 2FA."
        )

        notice.setWordWrap(True)
        notice.setObjectName("subtitle")
        notice_panel = QFrame()
        notice_panel.setObjectName("notice")
        notice_layout = QVBoxLayout(notice_panel)
        notice_layout.setContentsMargins(12, 8, 12, 8)
        notice_layout.addWidget(notice)
        layout.addWidget(notice_panel)

        self.search_input.textChanged.connect(
            self._render
        )

        self.filter_combo.currentIndexChanged.connect(
            self._render
        )

        self.refresh_button.clicked.connect(
            self.refresh
        )

        self.table.itemSelectionChanged.connect(
            self._update_resume_button
        )

        self.resume_button.clicked.connect(
            self._resume_selected
        )

    def _metric(self, layout, title, row, column, color=TEXT, span=1):
        card, value = metric_card(title, "0", color)
        card.layout().setContentsMargins(11, 7, 11, 7)
        value.setObjectName("compactMetricValue")
        layout.addWidget(card, row, column, 1, span)
        return value

    def set_service(self, service):

        self.clear()
        self._service = service

        self.refresh_button.setEnabled(
            service is not None
        )

        if service is not None:
            self.refresh()

    def clear(self):

        self._service = None
        self._report = ActionRequiredReport(items=())
        self._load_failed = False

        self.search_input.blockSignals(True)
        self.filter_combo.blockSignals(True)

        self.search_input.clear()
        self.filter_combo.setCurrentIndex(0)

        self.search_input.blockSignals(False)
        self.filter_combo.blockSignals(False)

        self.table.clearSelection()
        self.table.clearContents()
        self.table.setRowCount(0)

        self._update_metrics()

        self.resume_button.setEnabled(False)
        self.refresh_button.setEnabled(False)

        self.status_label.setText(
            "No unlocked vault session."
        )

    def refresh(self, *_):

        if self._service is None:
            self.clear()
            return

        try:
            self._report = self._service.load()
            self._load_failed = False

        except Exception:
            self._report = ActionRequiredReport(items=())
            self._load_failed = True

        self._render()

    def _update_metrics(self):
        for label, value in (
            (self.total_label, self._report.total),
            (self.two_factor_label, self._report.two_factor_count),
            (self.human_verification_label, self._report.human_verification_count),
            (self.recovery_label, self._report.recovery_count),
            (self.other_label, self._report.other_count),
            (self.restricted_label, self._report.restricted_count),
            (self.manual_only_label, self._report.manual_only_count),
        ):
            set_metric_value(label, value)

    def _selected_item(self):

        selection = self.table.selectionModel()

        if selection is None:
            return None

        rows = selection.selectedRows()

        if len(rows) != 1:
            return None

        cell = self.table.item(rows[0].row(), 0)

        if cell is None:
            return None

        identifier = cell.data(
            Qt.ItemDataRole.UserRole
        )

        for item in self._report.items:

            if item.row_id == identifier:
                return item

        return None

    def _update_resume_button(self, *_):

        item = self._selected_item()

        available = (
            self._service is not None
            and not self._load_failed
            and not self._resuming
            and getattr(
                self._service,
                "can_resume",
                False,
            )
            and item is not None
            and not item.is_restricted
            and not item.manual_only
            and item.intervention_id is not None
            and item.can_resume
        )

        self.resume_button.setEnabled(
            bool(available)
        )

    def _resume_selected(self, *_):

        self._update_resume_button()

        if not self.resume_button.isEnabled():
            return

        item = self._selected_item()
        service = self._service

        if item is None or service is None:
            return

        self._resuming = True
        self._update_resume_button()

        try:
            dialog = QMessageBox(self)

            dialog.setIcon(
                QMessageBox.Icon.Question
            )

            dialog.setWindowTitle(
                "Confirm Rotation Resumption"
            )

            dialog.setTextFormat(
                Qt.TextFormat.PlainText
            )

            dialog.setText(
                f"Return {item.name} to the rotation queue?"
            )

            dialog.setInformativeText(
                "The account will require a new authentication "
                "attempt. This does not bypass CAPTCHA or 2FA "
                "and does not immediately change the password."
            )

            dialog.setStandardButtons(
                QMessageBox.StandardButton.Yes
                | QMessageBox.StandardButton.No
            )

            dialog.setDefaultButton(
                QMessageBox.StandardButton.No
            )

            answer = dialog.exec()

            if answer != QMessageBox.StandardButton.Yes:
                return

            if (
                self._service is not service
                or not service.can_resume
                or self._load_failed
            ):
                return

            try:
                service.resume(
                    item.intervention_id,
                    confirmed=True,
                )

            except Exception:
                self.refresh()

                if self._service is service:
                    QMessageBox.warning(
                        self,
                        "Resumption Blocked",
                        "Unable to resume this account safely. "
                        "Review its authentication and recovery "
                        "status before trying again.",
                    )

                return

            self.refresh()

            if (
                self._service is service
                and not self._load_failed
            ):
                self.status_label.setText(
                    "Account returned to the pending "
                    "rotation queue."
                )

        finally:
            self._resuming = False
            self._update_resume_button()

    def _render(self, *_):

        self._update_metrics()

        if self._service is None:
            self.resume_button.setEnabled(False)
            return

        category = self.filter_combo.currentData()

        if category is None:
            category = ActionRequiredFilter.ALL
        else:
            category = ActionRequiredFilter(category)

        items = self._report.filtered(
            category=category,
            search=self.search_input.text(),
        )

        self.table.setSortingEnabled(False)
        self.table.clearSelection()
        self.table.clearContents()
        self.table.setRowCount(len(items))

        for row, item in enumerate(items):

            values = (
                item.name,
                item.url,
                item.username,
                item.challenge,
                item.category,
                item.stage,
                item.disposition,
                item.account_category or "Not classified",
                item.restriction_reason or "—",
            )

            for column, value in enumerate(values):

                cell = QTableWidgetItem(str(value))
                if column == 4:
                    if item.requires_recovery or item.is_restricted:
                        cell.setForeground(QColor(DANGER))
                    elif item.is_two_factor or item.manual_only:
                        cell.setForeground(QColor(WARNING))

                if item.is_restricted:

                    cell.setToolTip(
                        "Restricted account. "
                        "Automated website access is prohibited. "
                        "Password changes must be performed manually."
                    )

                elif item.manual_only:

                    cell.setToolTip(
                        "This account is not authorized "
                        "for automated rotation."
                    )

                if column == 8 and item.restriction_reason:

                    cell.setToolTip(
                        item.restriction_reason
                    )

                cell.setData(
                    Qt.ItemDataRole.UserRole,
                    item.row_id,
                )

                self.table.setItem(
                    row,
                    column,
                    cell,
                )

        self.table.setSortingEnabled(True)

        if self._load_failed:

            message = (
                "Unable to load account actions. "
                "Vault or intervention data requires review."
            )

        elif self._report.total == 0:

            message = (
                "No pending account actions."
            )

        elif not items:

            message = (
                "No accounts match the current filters."
            )

        else:

            message = (
                f"Showing {len(items)} of "
                f"{self._report.total} pending actions."
            )

        self.status_label.setText(message)
        self._update_resume_button()
