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


class AccountsPage(QWidget):

    def __init__(self, parent=None):
        super().__init__(parent)

        self.records = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(30, 30, 30, 30)
        layout.setSpacing(15)

        heading = QLabel("Accounts")
        heading.setObjectName("heading")

        subtitle = QLabel(
            "Manage and review your credential inventory."
        )
        subtitle.setObjectName("subtitle")

        layout.addWidget(heading)
        layout.addWidget(subtitle)

        toolbar = QHBoxLayout()

        self.search = QLineEdit()
        self.search.setPlaceholderText("Search accounts...")
        self.search.textChanged.connect(self.refresh)

        toolbar.addWidget(self.search, 1)

        demo_button = QPushButton("Load Demo Accounts")
        demo_button.clicked.connect(self.load_demo)

        toolbar.addWidget(demo_button)

        clear_button = QPushButton("Clear Demo")
        clear_button.clicked.connect(self.clear)

        toolbar.addWidget(clear_button)

        layout.addLayout(toolbar)

        self.summary = QLabel("0 accounts")
        layout.addWidget(self.summary)

        self.table = QTableWidget()
        self.table.setColumnCount(4)

        self.table.setHorizontalHeaderLabels([
            "Website",
            "Username",
            "Password",
            "Security Status",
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
            "Development mode — simulated accounts only."
        )
        footer.setObjectName("subtitle")

        layout.addWidget(footer)

    def load_demo(self):
        self.records = [
            ("Example Mail", "demo-user-1", "Weak"),
            ("Example Store", "demo-user-2", "Reused"),
            ("Example Gaming", "demo-user-3", "Strong"),
            ("Example Social", "demo-user-4", "Reused"),
            ("Example Cloud", "demo-user-5", "Strong"),
        ]

        self.refresh()

    def clear(self):
        self.records = []
        self.search.clear()
        self.refresh()

    def refresh(self, *_):
        query = self.search.text().casefold()

        records = [
            record for record in self.records
            if query in " ".join(record).casefold()
        ]

        self.table.setRowCount(len(records))

        for row, record in enumerate(records):
            name, username, status = record

            values = [
                name,
                username,
                "••••••••••••",
                status,
            ]

            for column, value in enumerate(values):
                item = QTableWidgetItem(value)

                if column == 2:
                    item.setTextAlignment(
                        Qt.AlignmentFlag.AlignCenter
                    )

                self.table.setItem(row, column, item)

        self.summary.setText(
            f"{len(records)} of {len(self.records)} accounts"
        )
