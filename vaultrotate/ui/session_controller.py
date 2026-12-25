from PySide6.QtCore import QObject
from PySide6.QtGui import QAction, QKeySequence
from PySide6.QtWidgets import QDialog

from vaultrotate.security.session import SessionMonitor
from vaultrotate.ui.vault_dialog import VaultDialog


class SessionController(QObject):

    def __init__(self, app, window, vault):
        super().__init__(window)

        self.app = app
        self.window = window
        self.vault = vault
        self.locking = False

        self.monitor = SessionMonitor(
            timeout_minutes=5,
            parent=self,
        )

        self.app.installEventFilter(self.monitor)

        self.monitor.lock_requested.connect(
            self.lock_vault
        )

        menu = self.window.menuBar().addMenu("Vault")

        self.lock_action = QAction(
            "Lock Vault",
            self.window,
        )

        self.lock_action.setShortcut(
            QKeySequence("Ctrl+Shift+L")
        )

        self.lock_action.triggered.connect(
            self.lock_vault
        )

        menu.addAction(self.lock_action)
        self.window.lock_button.clicked.connect(self.lock_action.trigger)
        self.window.lock_button.setEnabled(True)

        self.app.aboutToQuit.connect(self.shutdown)

        self.monitor.start()

    def lock_vault(self):
        if self.locking:
            return

        self.locking = True

        self.monitor.stop()
        self.window.action_required_page.clear()
        self.vault.lock()
        for dialog in self.window.findChildren(QDialog):
            if dialog.isVisible():
                dialog.reject()

        self.window.accounts_page.clear()
        self.window.security_dashboard.clear()
        self.window.hide()

        dialog = VaultDialog(self.vault)

        result = dialog.exec()

        if result == QDialog.DialogCode.Accepted:
            self.window.accounts_page.reload()
            self.window.load_action_required(self.vault)
            self.window.show()
            self.monitor.start()
            self.locking = False
        else:
            self.vault.lock()
            self.app.quit()

    def shutdown(self):
        self.window.action_required_page.clear()
        self.window.security_dashboard.shutdown_scan()
        self.window.security_dashboard.clear()
        self.monitor.stop()
        self.vault.lock()
