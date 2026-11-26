import pytest

from vaultrotate.core.models import Credential
from vaultrotate.storage.vault import Vault
from vaultrotate.storage.credentials import CredentialStore
from vaultrotate.ui.security_dashboard import SecurityDashboard


@pytest.fixture
def vault(tmp_path):
    instance = Vault(tmp_path / "vault.db")
    instance.create("Dummy-Dashboard-Test-Password!")

    yield instance

    instance.lock()


@pytest.fixture
def dashboard(qtbot, vault):
    widget = SecurityDashboard(vault)
    qtbot.addWidget(widget)

    yield widget

    widget.shutdown_scan()
    widget.clear()


def test_dashboard_initialization(dashboard):
    assert dashboard.worker is None
    assert dashboard.report is None
    assert dashboard.scan_button.isEnabled()


def test_dashboard_without_vault(qtbot):
    widget = SecurityDashboard()
    qtbot.addWidget(widget)

    assert widget.vault is None

    widget.scan()

    assert widget.worker is None


def test_scan_button_available(dashboard):
    assert dashboard.scan_button.text() == (
        "Run Security Scan"
    )


def test_cancel_button_initially_disabled(dashboard):
    assert not dashboard.cancel_button.isEnabled()


def test_progress_bar_initially_hidden(dashboard):
    assert dashboard.progress_bar.isHidden()


def test_initial_metrics(dashboard):
    assert len(dashboard.metrics) == 6

    for metric in dashboard.metrics.values():
        assert metric.text() == "—"


def test_dashboard_clear(dashboard):
    dashboard.metrics["total"].setText("100")

    dashboard.clear()

    assert dashboard.metrics["total"].text() == "—"
    assert dashboard.report is None
    assert dashboard.table.rowCount() == 0


def test_locked_vault_blocks_scan(dashboard, vault):
    vault.lock()

    dashboard.scan()

    assert dashboard.worker is None
    assert dashboard.report is None


def test_background_scan(qtbot, dashboard, vault):
    CredentialStore(vault).add(
        Credential(
            name="Dummy Account",
            url="https://example.invalid",
            username="dummy-user",
            password="password",
        )
    )

    dashboard.scan()

    qtbot.waitUntil(
        lambda: dashboard.worker is None,
        timeout=10000,
    )

    assert dashboard.report is not None
    assert dashboard.report.total_accounts == 1
    assert dashboard.report.weak_accounts == 1
    assert dashboard.table.rowCount() == 1


def test_clear_after_scan(qtbot, dashboard, vault):
    CredentialStore(vault).add(
        Credential(
            name="Dummy Account",
            url="https://example.invalid",
            username="dummy-user",
            password="password",
        )
    )

    dashboard.scan()

    qtbot.waitUntil(
        lambda: dashboard.worker is None,
        timeout=10000,
    )

    vault.lock()
    dashboard.clear()

    assert dashboard.report is None
    assert dashboard.table.rowCount() == 0
    assert not dashboard.accept_scan_results


def test_discard_active_scan(qtbot, dashboard, vault):
    CredentialStore(vault).add(
        Credential(
            name="Dummy Account",
            url="https://example.invalid",
            username="dummy-user",
            password="password",
        )
    )

    dashboard.scan()
    vault.lock()
    dashboard.clear()

    qtbot.waitUntil(
        lambda: dashboard.worker is None,
        timeout=10000,
    )

    assert dashboard.report is None
    assert dashboard.table.rowCount() == 0
    assert not dashboard.accept_scan_results
