from PySide6.QtCore import Qt

from PySide6.QtWidgets import (
    QWidget,
    QLabel,
    QVBoxLayout,
    QHBoxLayout,
    QFrame,
    QLineEdit,
    QComboBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QAbstractItemView,
)

from vaultrotate.core.action_required import (
    ActionRequiredFilter,
    ActionRequiredReport,
)


class ActionRequiredPage(QWidget):

    def __init__(self, parent=None):

        super().__init__(parent)

        self._service = None

        self._report = ActionRequiredReport(
            items=()
        )

        self._build_ui()

        self.clear()

    def _build_ui(self):

        layout = QVBoxLayout(self)

        layout.setContentsMargins(
            24, 24, 24, 24
        )

        layout.setSpacing(16)

        heading = QLabel("Action Required")

        heading.setStyleSheet(
            "font-size: 26px; font-weight: bold;"
        )

        layout.addWidget(heading)

        description = QLabel(
            "Review accounts requiring authentication "
            "or manual intervention."
        )

        description.setWordWrap(True)

        layout.addWidget(description)

        metrics = QHBoxLayout()

        self.total_label = self._metric(
            metrics,
            "Awaiting action",
        )

        self.two_factor_label = self._metric(
            metrics,
            "2FA Required",
        )

        self.recovery_label = self._metric(
            metrics,
            "Recovery Required",
        )

        self.other_label = self._metric(
            metrics,
            "Other Actions",
        )

        layout.addLayout(metrics)

        controls = QHBoxLayout()

        self.search_input = QLineEdit()

        self.search_input.setPlaceholderText(
            "Search accounts, websites or challenges..."
        )

        self.search_input.setClearButtonEnabled(
            True
        )

        controls.addWidget(
            self.search_input,
            1,
        )

        self.filter_combo = QComboBox()

        for category in ActionRequiredFilter:

            self.filter_combo.addItem(
                category.value,
                category,
            )

        controls.addWidget(
            self.filter_combo
        )

        self.refresh_button = QPushButton(
            "Refresh"
        )

        controls.addWidget(
            self.refresh_button
        )

        layout.addLayout(controls)

        self.status_label = QLabel()

        self.status_label.setWordWrap(True)

        layout.addWidget(
            self.status_label
        )

        self.table = QTableWidget()

        self.table.setColumnCount(7)

        self.table.setHorizontalHeaderLabels([
            "Account",
            "Website",
            "Username",
            "Challenge",
            "Category",
            "Stage",
            "Action",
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

        self.table.setAlternatingRowColors(
            True
        )

        self.table.setSortingEnabled(
            True
        )

        self.table.verticalHeader().setVisible(
            False
        )

        header = self.table.horizontalHeader()

        header.setSectionResizeMode(
            QHeaderView.ResizeMode.Interactive
        )

        header.setStretchLastSection(
            True
        )

        layout.addWidget(
            self.table,
            1,
        )

        notice = QLabel(
            "Deferred accounts are excluded from "
            "automatic rotation until explicitly resolved."
        )

        notice.setWordWrap(True)

        layout.addWidget(notice)

        self.search_input.textChanged.connect(
            self._render
        )

        self.filter_combo.currentIndexChanged.connect(
            self._render
        )

        self.refresh_button.clicked.connect(
            self.refresh
        )

    def _metric(self, layout, title):

        frame = QFrame()

        frame.setFrameShape(
            QFrame.Shape.StyledPanel
        )

        content = QVBoxLayout(frame)

        caption = QLabel(title)

        value = QLabel("0")

        value.setStyleSheet(
            "font-size: 28px; font-weight: bold;"
        )

        content.addWidget(caption)
        content.addWidget(value)

        layout.addWidget(frame)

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

        self._report = ActionRequiredReport(
            items=()
        )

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

        self.refresh_button.setEnabled(False)

        self.status_label.setText(
            "No unlocked vault session."
        )

    def refresh(self, *_):

        if self._service is None:

            self.clear()

            return

        try:

            self._report = (
                self._service.load()
            )

        except Exception:

            self._report = ActionRequiredReport(
                items=()
            )

            self._render()

            self.status_label.setText(
                "Unable to load authentication actions. "
                "Vault or intervention data requires review."
            )

            return

        self._render()

    def _update_metrics(self):

        self.total_label.setText(
            str(self._report.total)
        )

        self.two_factor_label.setText(
            str(self._report.two_factor_count)
        )

        self.recovery_label.setText(
            str(self._report.recovery_count)
        )

        self.other_label.setText(
            str(self._report.other_count)
        )

    def _render(self, *_):

        self._update_metrics()

        if self._service is None:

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

        self.table.setSortingEnabled(
            False
        )

        self.table.clearContents()

        self.table.setRowCount(
            len(items)
        )

        for row, item in enumerate(items):

            values = (
                item.name,
                item.url,
                item.username,
                item.challenge,
                item.category,
                item.stage,
                item.disposition,
            )

            for column, value in enumerate(values):

                cell = QTableWidgetItem(
                    str(value)
                )

                cell.setData(
                    Qt.ItemDataRole.UserRole,
                    item.intervention_id,
                )

                self.table.setItem(
                    row,
                    column,
                    cell,
                )

        self.table.setSortingEnabled(
            True
        )

        if self._report.total == 0:

            message = (
                "No pending authentication actions."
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

        self.status_label.setText(
            message
        )
