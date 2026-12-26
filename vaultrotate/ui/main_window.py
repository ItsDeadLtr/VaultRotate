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
from vaultrotate.ui.workspace_pages import SecurityPage, RotationPage, ActivityPage, SettingsPage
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

        self.security_page = SecurityPage(self.security_dashboard)
        self.rotation_page = RotationPage()
        self.pages.addWidget(self.security_page)
        self.pages.addWidget(self.rotation_page)

        self.action_required_page = ActionRequiredPage()
        self.manual_attention = QLabel("Manual changes: unlock vault to review")
        self.manual_attention.setObjectName("statusText")
        self.manual_attention.setWordWrap(True)
        self.manual_attention_button = QPushButton("Review staged manual changes")
        self.manual_attention_button.setEnabled(False)
        self.manual_attention_button.clicked.connect(lambda: self.pages.setCurrentIndex(3))
        self.action_required_page.layout().addWidget(self.manual_attention)
        self.action_required_page.layout().addWidget(self.manual_attention_button)
        self.pages.addWidget(self.action_required_page)

        self.activity_page = ActivityPage()
        self.settings_page = SettingsPage()
        self.pages.addWidget(self.activity_page)
        self.pages.addWidget(self.settings_page)

        self.security_page.scan_requested.connect(lambda: self.pages.setCurrentIndex(0))
        self.security_page.rotate_requested.connect(self.open_rotation)
        self.rotation_page.action_required.connect(lambda: self.pages.setCurrentIndex(4))
        self.rotation_page.changed.connect(self.accounts_changed)
        self.accounts_page.changed.connect(self.accounts_changed)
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
            (2, "Security"),
            (3, "Rotation"),
            (4, "Action Required"),
        ])
        layout.addSpacing(12)
        add_section("Management", [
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

    def load_workspace(self, vault):
        self.rotation_page.set_vault(vault)
        self.security_page.set_vault(vault)
        self.activity_page.set_vault(vault)
        self.settings_page.set_vault(vault)
        self.update_manual_attention()

    def update_manual_attention(self):
        if not self.rotation_page.unlocked() or not self.rotation_page.available:
            self.manual_attention.setText("Manual changes: unavailable")
            self.manual_attention_button.setEnabled(False)
        else:
            count = len(self.rotation_page.pending)
            self.manual_attention.setText(f"Staged manual changes: {count} — review in Rotation.")
            self.manual_attention_button.setEnabled(bool(count))

    def clear_workspace(self):
        for page in (self.rotation_page, self.security_page, self.activity_page, self.settings_page):
            page.clear()
        self.update_manual_attention()

    def accounts_changed(self):
        self.security_dashboard.clear()
        self.accounts_page.reload()
        self.security_page.refresh()
        self.activity_page.refresh()
        self.rotation_page.refresh()
        self.update_manual_attention()

    def open_rotation(self, account_id):
        self.pages.setCurrentIndex(3)
        self.rotation_page.search.clear()
        self.rotation_page.select(account_id)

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

        current = self.pages.widget(index)
        if current is self.action_required_page:
            if self.action_required_page._service is not None:
                self.action_required_page.refresh()
            self.rotation_page.refresh()
            self.update_manual_attention()
        elif current in (self.security_page, self.rotation_page, self.activity_page, self.settings_page):
            current.refresh()
