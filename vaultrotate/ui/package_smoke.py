"""Offline smoke exercise for source and frozen applications."""

import os
import secrets
import sys
import traceback
from pathlib import Path
from tempfile import TemporaryDirectory

from PySide6.QtGui import QPixmap
from PySide6.QtWidgets import QApplication

from vaultrotate.core.models import Credential
from vaultrotate.security.password_strength import analyze_password
from vaultrotate.storage.backup import backup_vault
from vaultrotate.storage.backup_verifier import verify_backup
from vaultrotate.storage.credentials import CredentialStore
from vaultrotate.storage.rotation_lock import rotation_execution_lock
from vaultrotate.storage.vault import Vault
from vaultrotate.ui.main_window import MainWindow
from vaultrotate.ui.theme import install_theme
from vaultrotate.version import APP_VERSION


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def progress(stage):
    if sys.stdout is not None:
        print(f"[smoke] {stage}", flush=True)


def run_smoke_test():
    progress("Initializing Qt")
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    app = QApplication([sys.argv[0]])
    app.setApplicationName("VaultRotate")
    app.setApplicationVersion(APP_VERSION)
    install_theme(app)
    window = None

    try:
        progress("Checking bundled artwork")
        logo = Path(__file__).resolve().parents[1] / "assets" / "vaultrotate.png"
        require(not QPixmap(str(logo)).isNull(), "Bundled logo is missing")
        master = secrets.token_urlsafe(32)
        password = secrets.token_urlsafe(24)
        with TemporaryDirectory(prefix="vaultrotate-smoke-") as directory:
            path = Path(directory)
            vault = Vault(path / "test.db")
            try:
                progress("Creating synthetic encrypted vault")
                vault.create(master)
                store = CredentialStore(vault)
                account_id = store.add(Credential(
                    name="Synthetic test account",
                    url="https://example.invalid",
                    username="dummy-user",
                    password=password,
                ))

                progress("Checking credential round trip and password analysis")
                vault.lock()
                require(vault.unlock(master), "Vault unlock failed")
                record = store.get(account_id)
                require(
                    record is not None and record.password.get_secret_value() == password,
                    "Credential round trip failed",
                )
                require(
                    analyze_password(password).length == len(password),
                    "Password analyzer failed",
                )
                progress("Checking native rotation lock")
                with rotation_execution_lock(vault.path, vault=vault) as lease:
                    lease.require_owner(vault.path, vault=vault)

                progress("Checking encrypted backup and verification")
                backup_path = backup_vault(vault, path / "test-backup.vault")
                report = verify_backup(backup_path, master)
                require(report.valid and report.credentials == 1, "Backup verification failed")

                progress("Checking desktop UI")
                window = MainWindow()
                window.accounts_page.set_vault(vault)
                window.security_dashboard.set_vault(vault)
                window.load_action_required(vault)
                window.show()
                app.processEvents()
                require(
                    window.accounts_page.table.rowCount() == 1,
                    "Account table failed to render",
                )
                require(
                    window.security_dashboard.report is None
                    and not window.security_dashboard.online_scan.isChecked(),
                    "Unexpected scan state",
                )
                require(APP_VERSION in window.windowTitle(), "Incorrect version")
            finally:
                progress("Cleaning up synthetic vault and UI")
                if window is not None:
                    window.accounts_page.clear()
                    window.security_dashboard.clear()
                    window.action_required_page.clear()
                    window.close()
                vault.lock()
        progress("All smoke checks passed")
        return 0
    except Exception:
        if sys.stderr is not None:
            traceback.print_exc()
        return 1
