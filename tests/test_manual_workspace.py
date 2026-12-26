import sqlite3
from contextlib import closing

import pytest
from pydantic import SecretStr

from vaultrotate.core.models import Credential
from vaultrotate.core.rotation import create_rotation_task
from vaultrotate.storage.backup import backup_vault
from vaultrotate.storage.backup_verifier import verify_backup
from vaultrotate.storage.credential_guard import CredentialGuardError, ProtectionReason
from vaultrotate.storage.credentials import CredentialStore
from vaultrotate.storage.exporter import export_credentials, PendingManualRotationExportError
from vaultrotate.storage.manual_rotation import ManualRotationStore, ManualRotationError
from vaultrotate.storage.recovery_journal import RecoveryJournal
from vaultrotate.storage.rotation_repository import RotationRepository, RotationRepositoryError
from vaultrotate.storage.vault import Vault
from vaultrotate.storage.workspace_settings import load_timeout, save_timeout
from vaultrotate.ui.main_window import MainWindow
from vaultrotate.ui.workspace_pages import VerifiedPasswordDialog
from vaultrotate.security.session import SessionMonitor

MASTER = "Synthetic-Master-Password-2026!"
OLD = "Old-Synthetic-Password-2026!"


@pytest.fixture
def setup(tmp_path):
    vault = Vault(tmp_path / "vault.db")
    vault.create(MASTER)
    credential = Credential(name="Test bank", url="https://example.invalid",
                            username="test", password=OLD, notes="Preserve note")
    store = CredentialStore(vault)
    store.add(credential)
    manual = ManualRotationStore(vault)
    manual.initialize()
    return vault, credential, store, manual


def test_stage_preserves_original_blocks_edit_export_and_survives_restart(setup, tmp_path):
    vault, credential, store, manual = setup
    epoch = vault.session_epoch
    task = manual.stage(credential.id, epoch=epoch)
    new = manual.replacement(credential.id, epoch=epoch).get_secret_value()
    assert new != OLD and len(new) == 32
    assert store.get(credential.id).password.get_secret_value() == OLD
    assert ProtectionReason.MANUAL_ROTATION in store.get_protection(credential.id).reasons
    with pytest.raises(CredentialGuardError):
        store.update(credential)
    with pytest.raises(CredentialGuardError):
        store.delete(credential.id)
    with pytest.raises(CredentialGuardError):
        manual.stage(credential.id, epoch=epoch)
    with pytest.raises(PendingManualRotationExportError):
        export_credentials(vault, tmp_path / "blocked.csv")
    assert not (tmp_path / "blocked.csv").exists()
    assert new.encode() not in vault.path.read_bytes()
    backup = backup_vault(vault, tmp_path / "backup.vault")
    report = verify_backup(backup, MASTER)
    assert report.valid and report.review_required == 1
    vault.lock()
    assert vault.unlock(MASTER)
    with pytest.raises(PermissionError):
        manual.replacement(credential.id, epoch=epoch)
    assert manual.list_pending() == (task,)
    assert manual.replacement(credential.id, epoch=vault.session_epoch).get_secret_value() == new
    with pytest.raises(ManualRotationError):
        manual.resolve(credential.id, outcome="replacement", epoch=vault.session_epoch)
    event = manual.resolve(credential.id, outcome="replacement", confirmed=True, epoch=vault.session_epoch)
    assert event.outcome == "Replacement confirmed"
    assert manual.list_pending() == ()
    assert manual.history() == (event,)
    current = store.get(credential.id)
    assert current.password.get_secret_value() == new
    assert current.notes == credential.notes and current.url == credential.url
    assert export_credentials(vault, tmp_path / "verified.csv").exported == 1


@pytest.mark.parametrize("outcome,expected", [("original", OLD), ("different", "Other-Synthetic-Verified!2026")])
def test_resolution_uses_explicit_verified_outcome(setup, outcome, expected):
    vault, credential, store, manual = setup
    manual.stage(credential.id, epoch=vault.session_epoch, custom_password=SecretStr("Custom-Stage-2026!"))
    event = manual.resolve(credential.id, outcome=outcome, confirmed=True,
                           actual_password=SecretStr(expected) if outcome == "different" else None,
                           epoch=vault.session_epoch)
    assert manual.history() == (event,)
    assert store.get(credential.id).password.get_secret_value() == expected
    assert not store.get_protection(credential.id).is_protected


def test_corruption_preserves_staging_and_rejects_backup(setup, tmp_path):
    vault, credential, store, manual = setup
    manual.stage(credential.id, epoch=vault.session_epoch)
    with closing(sqlite3.connect(vault.path)) as connection, connection:
        connection.execute("UPDATE manual_rotation_pending SET encrypted_data = ?", (b"tampered",))
    with pytest.raises(ManualRotationError):
        manual.resolve(credential.id, outcome="replacement", confirmed=True, epoch=vault.session_epoch)
    assert store.get(credential.id).password.get_secret_value() == OLD
    assert store.get_protection(credential.id).is_protected
    assert not verify_backup(backup_vault(vault, tmp_path / "damaged.vault"), MASTER).valid


def test_settings_persist_and_monitor_uses_new_timeout(setup, qtbot):
    vault, _, _, _ = setup
    assert load_timeout(vault) == 5
    save_timeout(vault, 10, epoch=vault.session_epoch)
    assert load_timeout(vault) == 10
    monitor = SessionMonitor()
    monitor.start()
    monitor.set_timeout_minutes(10)
    assert monitor.timer.interval() == 600000
    monitor.stop()
    vault.lock()
    assert vault.unlock(MASTER)
    assert load_timeout(vault) == 10
    with pytest.raises(ValueError):
        save_timeout(vault, 0, epoch=vault.session_epoch)


def test_real_workspace_pages_stage_and_resolve(setup, qtbot, monkeypatch):
    vault, credential, store, manual = setup
    window = MainWindow()
    qtbot.addWidget(window)
    window.accounts_page.set_vault(vault)
    window.security_dashboard.set_vault(vault)
    window.load_action_required(vault)
    window.load_workspace(vault)
    for index in (2, 3, 5, 6):
        window.pages.setCurrentIndex(index)
        assert window.pages.currentWidget() is not None
    window.open_rotation(credential.id)
    page = window.rotation_page
    assert page.selection() == credential.id
    monkeypatch.setattr(page, "authorize", lambda: vault.session_epoch)
    page.stage()
    assert len(manual.list_pending()) == 1
    page.select(credential.id)
    assert page.reveal_button.isEnabled()
    monkeypatch.setattr(page, "confirm", lambda *args: True)
    page.resolve("replacement")
    assert manual.list_pending() == ()
    window.pages.setCurrentIndex(5)
    assert window.activity_page.table.rowCount() == 1
    assert "Replacement confirmed" in window.activity_page.table.item(0, 1).text()
    assert store.get(credential.id).password.get_secret_value() != OLD
    window.clear_workspace()
    assert page.table.rowCount() == 0 and not page.stage_button.isEnabled()
    assert window.security_page.table.rowCount() == 0
    assert window.activity_page.table.rowCount() == 0


def test_password_dialog_requires_matching_confirmation(qtbot):
    dialog = VerifiedPasswordDialog(None, staging=True)
    qtbot.addWidget(dialog)
    dialog.first.setText("one")
    dialog.second.setText("two")
    dialog.confirmation.setChecked(True)
    assert not dialog.save.isEnabled()
    dialog.second.setText("one")
    assert dialog.save.isEnabled()
    dialog.reject()
    assert not dialog.first.text() and not dialog.second.text()


def test_pending_manual_blocks_automation_admission(setup, monkeypatch):
    vault, credential, _, manual = setup
    journal = RecoveryJournal(vault, vault.path)
    journal.initialize()
    repository = RotationRepository(journal)
    repository.initialize()
    # Simulate a separately approved origin; production policy remains empty.
    monkeypatch.setattr("vaultrotate.storage.rotation_repository.require_stored_account_allowed",
                        lambda *args, **kwargs: None)
    manual.stage(credential.id, epoch=vault.session_epoch)
    with pytest.raises(RotationRepositoryError, match="staged manual"):
        repository.add(create_rotation_task(credential.id, 40))


def test_existing_protected_task_blocks_manual_stage(setup, monkeypatch):
    vault, credential, _, manual = setup
    journal = RecoveryJournal(vault, vault.path)
    journal.initialize()
    repository = RotationRepository(journal)
    repository.initialize()
    monkeypatch.setattr("vaultrotate.storage.rotation_repository.require_stored_account_allowed",
                        lambda *args, **kwargs: None)
    repository.add(create_rotation_task(credential.id, 40))
    with pytest.raises(CredentialGuardError):
        manual.stage(credential.id, epoch=vault.session_epoch)
    assert not manual.list_pending()
