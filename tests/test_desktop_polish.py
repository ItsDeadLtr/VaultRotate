"""Regression checks for desktop presentation and existing action wiring."""

from types import SimpleNamespace

from PySide6.QtWidgets import QLineEdit, QPushButton

from vaultrotate.ui.action_required_page import ActionRequiredPage
from vaultrotate.ui.main_window import MainWindow
from vaultrotate.ui.security_dashboard import SecurityDashboard
from vaultrotate.ui.session_controller import SessionController
from vaultrotate.ui.theme import ACCENT, BACKGROUND, SURFACE
from vaultrotate.ui.vault_dialog import VaultDialog


def test_dashboard_has_one_scan_button_and_online_is_opt_in(qtbot):
    dashboard = SecurityDashboard()
    qtbot.addWidget(dashboard)

    buttons = [
        button for button in dashboard.findChildren(QPushButton)
        if button.text() == "Run Security Scan"
    ]
    assert buttons == [dashboard.scan_button]
    assert not dashboard.online_scan.isChecked()
    assert all(label.text() == "—" for label in dashboard.metrics.values())


def test_sidebar_stays_synchronized_with_current_page(qtbot):
    window = MainWindow()
    qtbot.addWidget(window)

    window.navigation.button(3).click()
    assert window.pages.currentIndex() == 3
    window.pages.setCurrentIndex(1)
    assert window.navigation.checkedId() == 1
    assert window.pages.currentWidget() is window.accounts_page
    assert not window.lock_button.isEnabled()


def test_sidebar_lock_uses_existing_session_action(qtbot, qapp, monkeypatch):
    window = MainWindow()
    qtbot.addWidget(window)
    calls = []
    monkeypatch.setattr(
        SessionController, "lock_vault",
        lambda self: calls.append("lock"),
    )
    controller = SessionController(qapp, window, object())

    try:
        assert window.lock_button.isEnabled()
        window.lock_button.click()
        assert calls == ["lock"]
        controller.lock_action.trigger()
        assert calls == ["lock", "lock"]
    finally:
        controller.monitor.stop()
        qapp.removeEventFilter(controller.monitor)
        qapp.aboutToQuit.disconnect(controller.shutdown)


def test_action_required_prioritizes_category_and_action(qtbot):
    page = ActionRequiredPage()
    qtbot.addWidget(page)

    header = page.table.horizontalHeader()
    assert [header.logicalIndex(i) for i in range(3)] == [0, 4, 6]
    assert page.table.horizontalHeaderItem(0).text() == "Account"
    assert page.table.horizontalHeaderItem(4).text() == "Category"
    assert page.table.horizontalHeaderItem(6).text() == "Action"
    assert not page.resume_button.isEnabled()


def test_vault_dialog_masks_and_clears_passwords(qtbot):
    dialog = VaultDialog(SimpleNamespace(is_initialized=False))
    qtbot.addWidget(dialog)

    assert dialog.password.echoMode() == QLineEdit.EchoMode.Password
    assert dialog.confirm.echoMode() == QLineEdit.EchoMode.Password
    dialog.password.setText("synthetic input")
    dialog.confirm.setText("synthetic input")
    dialog.reject()
    assert dialog.password.text() == ""
    assert dialog.confirm.text() == ""


def test_emerald_brand_and_project_credit(qtbot):
    window = MainWindow()
    qtbot.addWidget(window)

    assert (ACCENT, BACKGROUND, SURFACE) == ("#22c55e", "#0d1117", "#161b22")
    assert window.project_credit.text() == (
        "Made with ChatGPT for Skills Studio on Handshake."
    )
    assert window.project_credit.wordWrap()
