"""Working desktop pages for local security, manual rotation, activity and settings."""
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView, QCheckBox, QComboBox, QDialog, QFormLayout, QHBoxLayout,
    QHeaderView, QLabel, QLineEdit, QMessageBox, QPushButton, QSpinBox,
    QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)
from pydantic import SecretStr

from vaultrotate.security.account_access_policy import AccountAccessPolicy, AccountOperation
from vaultrotate.security.remediation import build_remediation_plan
from vaultrotate.storage.credentials import CredentialStore
from vaultrotate.storage.inventory import list_accounts
from vaultrotate.storage.manual_rotation import ManualRotationStore
from vaultrotate.storage.recovery_journal import RecoveryJournal
from vaultrotate.storage.rotation_repository import RotationRepository
from vaultrotate.storage.workspace_settings import DEFAULT_TIMEOUT, OPTIONS, load_timeout, save_timeout
from vaultrotate.ui.components import polish_table
from vaultrotate.ui.reauth_dialog import ReauthDialog


def label(text, role="subtitle"):
    widget = QLabel(text)
    widget.setTextFormat(Qt.TextFormat.PlainText)
    widget.setWordWrap(True)
    widget.setObjectName(role)
    return widget


def button(text, callback, primary=False):
    widget = QPushButton(text)
    if primary:
        widget.setObjectName("primary")
    widget.clicked.connect(callback)
    return widget


class WorkspacePage(QWidget):
    def __init__(self, title, description, parent=None):
        super().__init__(parent)
        self.vault = None
        self.layout = QVBoxLayout(self)
        self.layout.setContentsMargins(24, 22, 24, 20)
        self.layout.setSpacing(12)
        self.layout.addWidget(label(title, "heading"))
        self.layout.addWidget(label(description))
        self.status = label("Unlock the vault to continue.", "statusText")

    def set_vault(self, vault):
        self.clear()
        self.vault = vault
        self.refresh()

    def clear(self):
        self.vault = None
        self.status.setText("Unlock the vault to continue.")

    def unlocked(self):
        return self.vault is not None and self.vault.is_unlocked

    def authorize(self):
        if not self.unlocked():
            return None
        vault = self.vault
        epoch = vault.session_epoch
        dialog = ReauthDialog(vault, self)
        accepted = dialog.exec() == QDialog.DialogCode.Accepted
        dialog.deleteLater()
        return epoch if accepted and self.vault is vault and vault.is_current_session(epoch) else None

    def confirm(self, title, text):
        return QMessageBox.question(
            self, title, text, QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        ) == QMessageBox.StandardButton.Yes


class TablePage(WorkspacePage):
    def __init__(self, title, description, columns, parent=None):
        super().__init__(title, description, parent)
        self.toolbar = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search…")
        self.search.setClearButtonEnabled(True)
        self.search.setAccessibleName(f"Search {title.lower()}")
        self.toolbar.addWidget(self.search, 1)
        self.toolbar.addWidget(button("Refresh", self.refresh))
        self.layout.addLayout(self.toolbar)
        self.table = QTableWidget(0, len(columns))
        self.table.setHorizontalHeaderLabels(columns)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().hide()
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        polish_table(self.table)
        self.layout.addWidget(self.table, 1)
        self.layout.addWidget(self.status)
        self.rows = []
        self.search.textChanged.connect(self.render)

    def render(self, *_):
        query = self.search.text().casefold()
        self.table.setRowCount(0)
        if not self.unlocked():
            return
        for record_id, values in self.rows:
            if query not in " ".join(map(str, values)).casefold():
                continue
            row = self.table.rowCount()
            self.table.insertRow(row)
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                item.setData(Qt.ItemDataRole.UserRole, record_id)
                self.table.setItem(row, column, item)

    def selection(self):
        selected = self.table.selectionModel().selectedRows()
        if not selected or not self.unlocked():
            return None
        return self.table.item(selected[0].row(), 0).data(Qt.ItemDataRole.UserRole)

    def select(self, account_id):
        for row in range(self.table.rowCount()):
            if self.table.item(row, 0).data(Qt.ItemDataRole.UserRole) == account_id:
                self.table.selectRow(row)
                return

    def clear(self):
        super().clear()
        self.rows = []
        self.table.setRowCount(0)
        self.search.clear()


class SecurityPage(TablePage):
    scan_requested = Signal()
    rotate_requested = Signal(str)

    def __init__(self, dashboard, parent=None):
        super().__init__("Security", "Review account access policy and recommendations from the last security scan.",
                         ["Account", "Category", "Risk & recommendation", "Automation policy"], parent)
        self.dashboard = dashboard
        self.toolbar.addWidget(button("Go to security scan", self.scan_requested.emit, True))
        self.layout.addWidget(button("Review selected account in Rotation", self.move_to_rotation))

    def move_to_rotation(self):
        account_id = self.selection()
        if account_id:
            self.rotate_requested.emit(account_id)

    def refresh(self):
        self.rows = []
        if not self.unlocked():
            self.render()
            return
        try:
            report = self.dashboard.report
            recommendations = {} if report is None else {
                item.account_id: item for item in build_remediation_plan(report.accounts)
            }
            for account in list_accounts(self.vault):
                decision = AccountAccessPolicy().evaluate(
                    account.url, AccountOperation.CHANGE_PASSWORD,
                    category=account.category, user_restricted=account.manual_only,
                )
                recommendation = recommendations.get(account.id)
                risk = "Not scanned" if recommendation is None else (
                    f"{recommendation.risk_level.value} · {recommendation.action.value}"
                )
                policy = "Approved origin" if decision.allowed else decision.reason.value
                self.rows.append((account.id, (account.name, account.category.value, risk, policy)))
            self.status.setText("Risk results reflect the last scan, not live website status. "
                                "Website automation is not available in this build.")
        except Exception:
            self.rows = []
            self.status.setText("Unable to authenticate security inventory.")
        self.render()


class ReplacementDialog(QDialog):
    def __init__(self, password, parent):
        super().__init__(parent)
        self.setWindowTitle("Staged replacement password")
        layout = QVBoxLayout(self)
        layout.addWidget(label("Change the password on the official website yourself, then test a new login."))
        layout.addWidget(label("Reveal only when needed. Copying can expose a password to OS clipboard history. "
                               "Closing this dialog does not discard the encrypted replacement."))
        self.field = QLineEdit(password.get_secret_value())
        self.field.setReadOnly(True)
        self.field.setEchoMode(QLineEdit.EchoMode.Password)
        layout.addWidget(self.field)
        reveal = QCheckBox("Reveal password")
        reveal.toggled.connect(lambda show: self.field.setEchoMode(
            QLineEdit.EchoMode.Normal if show else QLineEdit.EchoMode.Password))
        layout.addWidget(reveal)
        layout.addWidget(button("Close", self.accept))

    def done(self, result):
        self.field.clear()
        super().done(result)


class VerifiedPasswordDialog(QDialog):
    def __init__(self, parent, *, staging=False):
        super().__init__(parent)
        self.setWindowTitle("Stage custom password" if staging else "Save a different verified password")
        layout = QVBoxLayout(self)
        layout.addWidget(label("Choose a unique password accepted by the website. Stage it before making any changes."
                               if staging else "Use only the password you have already independently verified on the website."))
        self.first = QLineEdit()
        self.second = QLineEdit()
        for field in (self.first, self.second):
            field.setEchoMode(QLineEdit.EchoMode.Password)
        self.first.setPlaceholderText("Custom replacement password" if staging else "Verified website password")
        self.second.setPlaceholderText("Confirm password")
        layout.addWidget(self.first)
        layout.addWidget(self.second)
        self.confirmation = QCheckBox("I will change the website only after staging succeeds." if staging else "I successfully signed in with this password.")
        layout.addWidget(self.confirmation)
        self.save = button("Stage replacement" if staging else "Save verified password", self.accept, True)
        self.save.setEnabled(False)
        self.first.textChanged.connect(self.validate)
        self.second.textChanged.connect(self.validate)
        self.confirmation.toggled.connect(self.validate)
        layout.addWidget(self.save)
        layout.addWidget(button("Cancel", self.reject))

    def validate(self, *_):
        self.save.setEnabled(bool(self.first.text()) and self.first.text() == self.second.text()
                             and self.confirmation.isChecked())

    def accept(self):
        self.validate()
        if self.save.isEnabled():
            super().accept()

    def reject(self):
        self.first.clear()
        self.second.clear()
        super().reject()

    def take_password(self):
        value = SecretStr(self.first.text())
        self.first.clear()
        self.second.clear()
        return value


class RotationPage(TablePage):
    changed = Signal()
    action_required = Signal()

    def __init__(self, parent=None):
        super().__init__("Rotation", "Guided manual changes: stage an encrypted replacement, change it on the official site, "
                         "test a fresh login and confirm the result.", ["Account", "Website", "Status"], parent)
        self.store = None
        self.available = False
        self.pending = set()
        self.blocked = set()
        self.length = QSpinBox()
        self.length.setRange(16, 128)
        self.length.setValue(32)
        self.length.setAccessibleName("Generated password length")
        self.toolbar.addWidget(label("Length"))
        self.toolbar.addWidget(self.length)
        self.stage_button = button("Generate & stage", self.stage, True)
        self.custom_button = button("Stage custom password", self.stage_custom)
        self.reveal_button = button("Reveal staged password", self.reveal)
        self.complete_button = button("Confirm new login", lambda: self.resolve("replacement"), True)
        self.cancel_button = button("Original still works", lambda: self.resolve("original"))
        self.different_button = button("Save different verified password", lambda: self.resolve("different"))
        for group in ((self.stage_button, self.custom_button, self.reveal_button, self.complete_button),
                      (self.cancel_button, self.different_button, button("Action Required", self.action_required.emit))):
            row = QHBoxLayout()
            for item in group:
                row.addWidget(item)
            self.layout.addLayout(row)
        self.table.itemSelectionChanged.connect(self.update_actions)
        self.update_actions()

    def set_vault(self, vault):
        self.clear()
        self.vault = vault
        try:
            store = ManualRotationStore(vault)
            store.initialize()
            self.store = store
        except Exception:
            self.status.setText("Unable to initialize encrypted manual rotation journal.")
            return
        self.refresh()

    def clear(self):
        self.store = None
        self.available = False
        self.pending = set()
        self.blocked = set()
        super().clear()
        if hasattr(self, "stage_button"):
            self.update_actions()

    def refresh(self):
        selected = self.selection()
        self.available = False
        self.rows = []
        self.pending = set()
        self.blocked = set()
        if self.unlocked() and self.store is not None:
            try:
                self.pending = {task.account_id for task in self.store.list_pending()}
                credentials = CredentialStore(self.vault)
                for account in list_accounts(self.vault):
                    protection = credentials.get_protection(account.id)
                    if account.id in self.pending:
                        status = "Staged — verify website password"
                    elif protection.is_protected:
                        self.blocked.add(account.id)
                        status = "Protected — resolve existing task"
                    else:
                        status = "Ready for manual change"
                    self.rows.append((account.id, (account.name, account.url, status)))
                self.available = True
                self.status.setText(f"{len(self.pending)} staged change(s). No automatic website login or password submission.")
            except Exception:
                self.rows = []
                self.pending = set()
                self.blocked = set()
                self.status.setText("Unable to authenticate rotation data. Existing recovery records were preserved.")
        self.render()
        if selected:
            self.select(selected)
        self.update_actions()

    def update_actions(self):
        account_id = self.selection()
        staged = self.available and self.store is not None and account_id in self.pending
        stage_allowed = bool(self.available and self.store and account_id and not staged and account_id not in self.blocked)
        self.stage_button.setEnabled(stage_allowed)
        self.custom_button.setEnabled(stage_allowed)
        for control in (self.reveal_button, self.complete_button, self.cancel_button, self.different_button):
            control.setEnabled(bool(staged))

    def stage(self):
        self._stage(custom=False)

    def stage_custom(self):
        self._stage(custom=True)

    def _stage(self, custom):
        account_id = self.selection()
        store = self.store
        if not self.available or not account_id or store is None or account_id in self.pending or account_id in self.blocked:
            return
        epoch = self.authorize()
        if epoch is None or self.store is not store:
            return
        password = None
        if custom:
            dialog = VerifiedPasswordDialog(self, staging=True)
            if dialog.exec() != QDialog.DialogCode.Accepted:
                dialog.deleteLater()
                return
            password = dialog.take_password()
            dialog.deleteLater()
            if self.store is not store:
                return
        try:
            store.stage(account_id, self.length.value(), epoch=epoch, custom_password=password)
            self.refresh()
            self.changed.emit()
            self.status.setText("Replacement securely staged. Select Reveal staged password before changing the website.")
        except Exception:
            self.status.setText("Could not stage a password. Existing credential was preserved.")
        finally:
            password = None

    def reveal(self):
        account_id = self.selection()
        store = self.store
        if store is None or account_id not in self.pending:
            return
        epoch = self.authorize()
        if epoch is None or self.store is not store:
            return
        try:
            dialog = ReplacementDialog(store.replacement(account_id, epoch=epoch), self)
            dialog.exec()
            dialog.deleteLater()
        except Exception:
            self.status.setText("Unable to access the staged password. The record was preserved.")

    def resolve(self, outcome):
        account_id = self.selection()
        store = self.store
        if store is None or account_id not in self.pending:
            return
        if outcome == "different":
            dialog = VerifiedPasswordDialog(self)
            if dialog.exec() != QDialog.DialogCode.Accepted:
                dialog.deleteLater()
                return
            actual = dialog.take_password()
            dialog.deleteLater()
        else:
            question = ("Have you successfully signed in to the official website using the staged replacement?"
                        if outcome == "replacement" else
                        "Have you successfully signed in with the ORIGINAL password? "
                        "The staged replacement will be discarded only if you confirm this.")
            if not self.confirm("Verify website password", question):
                return
            actual = None
        try:
            epoch = self.authorize()
            if epoch is None or self.store is not store:
                return
            store.resolve(account_id, outcome=outcome, confirmed=True, actual_password=actual, epoch=epoch)
            self.refresh()
            self.changed.emit()
            self.status.setText("Verified outcome saved in the encrypted vault and rotation history.")
        except Exception:
            self.status.setText("Unable to resolve this change safely. The staged password was preserved.")
        finally:
            actual = None


class ActivityPage(TablePage):
    def __init__(self, parent=None):
        super().__init__("Activity", "Local rotation history and unfinished changes; not a complete system audit log.",
                         ["Account", "Event", "Time (UTC)"], parent)

    def refresh(self):
        self.rows = []
        if self.unlocked():
            try:
                accounts = {a.id: a.name for a in list_accounts(self.vault)}
                store = ManualRotationStore(self.vault)
                events = [(task.account_id, "Manual password staged; pending", task.created_at)
                          for task in store.list_pending()]
                events.extend((e.account_id, e.outcome, e.timestamp) for e in store.history())
                journal = RecoveryJournal(self.vault, self.vault.path)
                repository = RotationRepository(journal)
                events.extend((task.account_id, "Protected task: " + task.state.value, task.updated_at.isoformat())
                              for task in repository.list_tasks())
                for account_id, outcome, stamp in sorted(events, key=lambda entry: entry[2], reverse=True):
                    self.rows.append((account_id, (accounts.get(account_id, "Removed account"), outcome, stamp)))
                self.status.setText(f"{len(self.rows)} recorded change(s) and task states. No passwords are shown.")
            except Exception:
                self.rows = []
                self.status.setText("Unable to authenticate activity history.")
        self.render()


class SettingsPage(WorkspacePage):
    timeout_changed = Signal(int)

    def __init__(self, parent=None):
        super().__init__("Settings", "Manage vault locking, encrypted backups, and credential export.", parent)
        self.timeout_minutes = DEFAULT_TIMEOUT
        form = QFormLayout()
        self.timeout = QComboBox()
        for minutes in OPTIONS:
            self.timeout.addItem(f"{minutes} minute(s)", minutes)
        self.timeout.setCurrentIndex(OPTIONS.index(DEFAULT_TIMEOUT))
        form.addRow("Lock after inactivity", self.timeout)
        self.layout.addLayout(form)
        self.save_button = button("Save auto-lock preference", self.save, True)
        self.layout.addWidget(self.save_button)
        self.layout.addWidget(label("Backup and data", "sectionHeading"))
        self.controls = [
            button("Lock vault now", lambda: self.run_controller("session_controller", "lock_vault")),
            button("Create encrypted backup", lambda: self.run_controller("backup_controller", "create_backup")),
            button("Verify encrypted backup", lambda: self.run_controller("backup_controller", "verify_backup_file")),
            button("Export CSV (plaintext)", lambda: self.run_controller("export_controller", "export_csv")),
        ]
        for control in self.controls:
            self.layout.addWidget(control)
        self.layout.addWidget(label("CSV exports contain plaintext credentials and are blocked while a manual change is staged. "
                                    "Keep encrypted backups; they include staged recovery information."))
        self.layout.addWidget(label("About VaultRotate", "sectionHeading"))
        self.layout.addWidget(label("Made with ChatGPT for Skills Studio on Handshake. MIT-licensed source evaluation."))
        self.layout.addWidget(self.status)
        self.layout.addStretch()
        self.clear()

    def clear(self):
        super().clear()
        self.timeout_minutes = DEFAULT_TIMEOUT
        self.timeout.setCurrentIndex(OPTIONS.index(DEFAULT_TIMEOUT))
        self.save_button.setEnabled(False)
        for control in self.controls:
            control.setEnabled(False)

    def refresh(self):
        if not self.unlocked():
            return
        try:
            self.timeout_minutes = load_timeout(self.vault)
            self.timeout.setCurrentIndex(OPTIONS.index(self.timeout_minutes))
            self.save_button.setEnabled(True)
            self.status.setText("Settings are encrypted in this vault.")
        except Exception:
            self.timeout_minutes = DEFAULT_TIMEOUT
            self.save_button.setEnabled(False)
            self.status.setText("Settings could not be authenticated; default lock timeout is used.")
        for control in self.controls:
            control.setEnabled(True)

    def save(self):
        vault = self.vault
        minutes = self.timeout.currentData()
        epoch = self.authorize()
        if epoch is None or self.vault is not vault:
            return
        try:
            save_timeout(vault, minutes, epoch=epoch)
            self.timeout_minutes = minutes
            self.timeout_changed.emit(minutes)
            self.status.setText("Encrypted auto-lock preference saved.")
        except Exception:
            self.status.setText("Unable to save settings safely.")

    def run_controller(self, name, method):
        if not self.unlocked():
            return
        controller = getattr(self.window(), name, None)
        if controller is not None:
            getattr(controller, method)()
        else:
            self.status.setText("This action becomes available after the vault session starts.")
