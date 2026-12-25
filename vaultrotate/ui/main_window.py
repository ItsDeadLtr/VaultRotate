from PySide6.QtCore import QSize
from PySide6.QtWidgets import (
    QButtonGroup,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from vaultrotate.core.action_required_factory import create_action_required_service
from vaultrotate.ui.accounts_page import AccountsPage
from vaultrotate.ui.action_required_page import ActionRequiredPage
from vaultrotate.ui.components import brand_header, navigation_icon
from vaultrotate.ui.security_dashboard import SecurityDashboard
from vaultrotate.ui.theme import STYLESHEET
from vaultrotate.version import APP_VERSION


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"VaultRotate by DeadLtr_ | v{APP_VERSION}")
        self.resize(1200, 780)
        self.setMinimumSize(900, 600)
        self.setStyleSheet(STYLESHEET)

        container = QWidget()
        container.setObjectName("workspace")
        self.setCentralWidget(container)
        root = QHBoxLayout(container)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        self.pages = QStackedWidget()
        root.addWidget(self.create_sidebar())
        root.addWidget(self.pages, 1)
        self.security_dashboard = SecurityDashboard()
        self.pages.addWidget(self.security_dashboard)
        self.accounts_page = AccountsPage()
        self.pages.addWidget(self.accounts_page)

        for name in ["Security", "Rotation"]:
            self.pages.addWidget(self.create_placeholder(name))

        self.action_required_page = ActionRequiredPage()
        self.pages.addWidget(self.action_required_page)

        for name in ["Activity", "Settings"]:
            self.pages.addWidget(self.create_placeholder(name))

        self.pages.currentChanged.connect(self.refresh_current_page)

    def create_sidebar(self):
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(218)
        layout = QVBoxLayout(sidebar)
        layout.setContentsMargins(14, 18, 14, 16)
        layout.setSpacing(4)
        layout.addLayout(brand_header(36))
        layout.addSpacing(18)

        self.navigation = QButtonGroup(self)
        self.navigation.setExclusive(True)

        def add_section(title, entries):
            label = QLabel(title)
            label.setObjectName("navSection")
            layout.addWidget(label)
            for index, name in entries:
                button = QPushButton(name)
                button.setObjectName("navButton")
                button.setIcon(navigation_icon(name))
                button.setIconSize(QSize(18, 18))
                button.setCheckable(True)
                self.navigation.addButton(button, index)
                layout.addWidget(button)
                button.clicked.connect(
                    lambda checked=False, i=index: self.pages.setCurrentIndex(i)
                )

        add_section("Workspace", [
            (0, "Dashboard"),
            (1, "Accounts"),
            (4, "Action Required"),
        ])
        layout.addSpacing(12)
        add_section("In development", [
            (2, "Security"),
            (3, "Rotation"),
            (5, "Activity"),
            (6, "Settings"),
        ])
        self.navigation.button(0).setChecked(True)
        layout.addStretch()

        session = QFrame()
        session.setObjectName("panel")
        session_layout = QVBoxLayout(session)
        session_layout.setContentsMargins(10, 8, 10, 8)
        session_layout.setSpacing(6)
        status = QLabel("Local encrypted vault")
        status.setObjectName("subtitle")
        status.setWordWrap(True)
        session_layout.addWidget(status)

        # The application connects this to the existing session action only
        # after a vault has been successfully unlocked.
        self.lock_button = QPushButton("Lock Vault")
        self.lock_button.setEnabled(False)
        self.lock_button.setToolTip("Lock the vault (Ctrl+Shift+L)")
        session_layout.addWidget(self.lock_button)
        layout.addWidget(session)

        version = QLabel(f"Version {APP_VERSION}")
        version.setObjectName("navSection")
        layout.addWidget(version)

        self.project_credit = QLabel(
            "Made with ChatGPT for Skills Studio on Handshake."
        )
        self.project_credit.setObjectName("projectCredit")
        self.project_credit.setWordWrap(True)
        layout.addWidget(self.project_credit)
        return sidebar

    def create_placeholder(self, name):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(12)
        heading = QLabel(name)
        heading.setObjectName("heading")
        layout.addWidget(heading)

        card = QFrame()
        card.setObjectName("panel")
        content = QVBoxLayout(card)
        content.setContentsMargins(20, 20, 20, 20)
        title = QLabel("In development")
        title.setObjectName("sectionHeading")
        content.addWidget(title)
        description = QLabel(
            "This module is not available in the current version. "
            "Use the Dashboard, Accounts or Action Required pages."
        )
        description.setObjectName("subtitle")
        description.setWordWrap(True)
        content.addWidget(description)
        back = QPushButton("Back to Dashboard")
        back.clicked.connect(lambda: self.pages.setCurrentIndex(0))
        content.addWidget(back)
        layout.addWidget(card)
        layout.addStretch()
        return page

    def load_action_required(self, vault):
        self.action_required_page.clear()

        try:
            service = create_action_required_service(vault)
            self.action_required_page.set_service(service)

        except Exception:
            self.action_required_page.clear()
            self.action_required_page.status_label.setText(
                "Unable to initialize authentication actions. "
                "Vault data requires review."
            )

    def refresh_current_page(self, index):
        button = self.navigation.button(index)
        if button is not None:
            button.setChecked(True)

        if self.pages.widget(index) is self.action_required_page:
            if self.action_required_page._service is not None:
                self.action_required_page.refresh()
