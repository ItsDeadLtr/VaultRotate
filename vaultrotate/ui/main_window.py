from vaultrotate.ui.action_required_page import ActionRequiredPage
from vaultrotate.core.action_required_factory import create_action_required_service

from vaultrotate.ui.security_dashboard import SecurityDashboard
from PySide6.QtWidgets import (
    QMainWindow, QWidget, QFrame, QLabel, QPushButton,
    QHBoxLayout, QVBoxLayout, QGridLayout, QStackedWidget,
    QProgressBar, QButtonGroup,
)
from vaultrotate.ui.theme import STYLESHEET
from vaultrotate.ui.accounts_page import AccountsPage


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("VaultRotate by DeadLtr_ | v0.1.0")
        self.resize(1100, 700)
        self.setMinimumSize(900, 600)
        self.setStyleSheet(STYLESHEET)
        container = QWidget()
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

        for name in ['Security', 'Rotation']:
            self.pages.addWidget(
                self.create_placeholder(name)
            )

        self.action_required_page = ActionRequiredPage()
        self.pages.addWidget(self.action_required_page)

        for name in ['Activity', 'Settings']:
            self.pages.addWidget(
                self.create_placeholder(name)
            )

        self.pages.currentChanged.connect(
            self.refresh_current_page
        )

    def create_sidebar(self):
        sidebar = QFrame()
        sidebar.setObjectName('sidebar')
        sidebar.setFixedWidth(205)
        layout = QVBoxLayout(sidebar)
        layout.setContentsMargins(16, 24, 16, 16)
        logo = QLabel("VaultRotate\nby DeadLtr_")
        logo.setStyleSheet('font-size: 24px; font-weight: bold; color: #22c55e;')
        layout.addWidget(logo)
        layout.addSpacing(25)
        self.navigation = QButtonGroup(self)
        self.navigation.setExclusive(True)
        for index, name in enumerate(['Dashboard', 'Accounts', 'Security', 'Rotation', 'Action Required', 'Activity', 'Settings']):
            button = QPushButton(name)
            button.setCheckable(True)
            self.navigation.addButton(button, index)
            layout.addWidget(button)
            button.clicked.connect(lambda checked=False, i=index: self.pages.setCurrentIndex(i))
            if index == 0:
                button.setChecked(True)
        layout.addStretch()
        status = QLabel('Local vault: Unlocked')
        status.setWordWrap(True)
        status.setStyleSheet('color: #8b949e;')
        layout.addWidget(status)
        layout.addWidget(QLabel('Version 0.1.0'))
        return sidebar

    def create_card(self, title, value, color):
        card = QFrame()
        card.setObjectName('card')
        layout = QVBoxLayout(card)
        layout.setContentsMargins(20, 20, 20, 20)
        label = QLabel(title)
        label.setStyleSheet('color: #8b949e;')
        number = QLabel(str(value))
        number.setStyleSheet(f'font-size: 36px; font-weight: bold; color: {color};')
        layout.addWidget(label)
        layout.addWidget(number)
        return card

    def create_dashboard(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(30, 30, 30, 30)
        layout.setSpacing(20)
        heading = QLabel('Security Overview')
        heading.setObjectName('heading')
        subtitle = QLabel('Manage, analyze and protect your credentials.')
        subtitle.setObjectName('subtitle')
        layout.addWidget(heading)
        layout.addWidget(subtitle)
        grid = QGridLayout()
        grid.setSpacing(15)
        cards = [('Total Accounts', 0, '#e6edf3'), ('Compromised', 0, '#f85149'), ('Reused Passwords', 0, '#d29922'), ('Successfully Rotated', 0, '#22c55e')]
        for index, (title, value, color) in enumerate(cards):
            grid.addWidget(self.create_card(title, value, color), index // 2, index % 2)
        layout.addLayout(grid)
        progress_card = QFrame()
        progress_card.setObjectName('card')
        progress_layout = QVBoxLayout(progress_card)
        progress_layout.setContentsMargins(20, 20, 20, 20)
        progress_layout.addWidget(QLabel('Password Rotation Progress'))
        progress = QProgressBar()
        progress.setValue(0)
        progress_layout.addWidget(progress)
        progress_layout.addWidget(QLabel('No active rotation tasks'))
        layout.addWidget(progress_card)
        activity = QFrame()
        activity.setObjectName('card')
        activity_layout = QVBoxLayout(activity)
        activity_layout.setContentsMargins(20, 20, 20, 20)
        activity_layout.addWidget(QLabel('Recent Activity'))
        activity_layout.addWidget(QLabel('[SYSTEM] VaultRotate initialized.'))
        activity_layout.addWidget(QLabel('[VAULT] Awaiting secure vault setup.'))
        layout.addWidget(activity)
        start = QPushButton('Start Password Rotation')
        start.setObjectName('primary')
        start.setEnabled(False)
        layout.addWidget(start)
        layout.addStretch()
        return page

    def create_placeholder(self, name):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(30, 30, 30, 30)
        heading = QLabel(name)
        heading.setObjectName('heading')
        description = QLabel('This module is currently under development.')
        description.setObjectName('subtitle')
        layout.addWidget(heading)
        layout.addWidget(description)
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
        if self.pages.widget(index) is self.action_required_page:
            if self.action_required_page._service is not None:
                self.action_required_page.refresh()
