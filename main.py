import os
import sys
import traceback
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path


def _run_smoke():
    try:
        from vaultrotate.ui.package_smoke import run_smoke_test
        return run_smoke_test()
    except Exception:
        if sys.stderr is not None:
            traceback.print_exc()
        return 1


def _self_test():
    # A windowed Windows executable has no standard output/error streams.
    # Enable file diagnostics only for the explicit synthetic smoke test.
    log_path = os.environ.get("VAULTROTATE_SMOKE_LOG")
    if not log_path:
        return _run_smoke()
    with Path(log_path).open("w", encoding="utf-8", buffering=1) as log:
        with redirect_stdout(log), redirect_stderr(log):
            print("[smoke] Starting offline smoke test", flush=True)
            return _run_smoke()


def main():
    if sys.argv[1:] == ["--self-test"]:
        return _self_test()

    from PySide6.QtGui import QIcon
    from PySide6.QtWidgets import QApplication, QDialog

    from vaultrotate.storage.vault import Vault
    from vaultrotate.ui.backup_controller import BackupController
    from vaultrotate.ui.export_controller import ExportController
    from vaultrotate.ui.main_window import MainWindow
    from vaultrotate.ui.session_controller import SessionController
    from vaultrotate.ui.theme import install_theme
    from vaultrotate.ui.vault_dialog import VaultDialog
    from vaultrotate.version import APP_VERSION

    app = QApplication(sys.argv)
    app.setWindowIcon(QIcon(str(Path(__file__).resolve().parent / "vaultrotate" / "assets" / "vaultrotate.png")))

    app.setApplicationName("VaultRotate")
    app.setApplicationDisplayName(
        "VaultRotate by DeadLtr_"
    )
    app.setOrganizationName("DeadLtr_")
    app.setApplicationVersion(APP_VERSION)
    install_theme(app)
    app.setQuitOnLastWindowClosed(False)

    vault = Vault()

    dialog = VaultDialog(vault)

    if dialog.exec() != QDialog.DialogCode.Accepted:
        vault.lock()
        return 0

    window = MainWindow()
    window.vault = vault
    window.accounts_page.set_vault(vault)
    window.security_dashboard.set_vault(vault)
    window.load_action_required(vault)

    controller = SessionController(
        app,
        window,
        vault,
    )

    window.session_controller = controller
    window.backup_controller = BackupController(window, vault)
    window.export_controller = ExportController(window, vault)

    app.setQuitOnLastWindowClosed(True)

    window.show()

    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
