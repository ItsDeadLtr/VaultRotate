from owned_rotation_helpers import defer_owned

from dataclasses import replace
from datetime import datetime, timezone

import pytest

from vaultrotate.core.models import Credential

from vaultrotate.core.rotation import RotationState

from vaultrotate.core.authentication_challenge import (
    ChallengeType,
    ChallengeStage,
    ChallengeCategory,
    ChallengeDisposition,
    RotationMode,
)

from vaultrotate.core.action_required import (
    ActionRequiredItem,
    ActionRequiredReport,
    ActionRequiredFilter,
)

from vaultrotate.core.action_required_factory import (
    create_action_required_service,
)

from vaultrotate.core.action_required_service import (
    ActionRequiredServiceError,
)

from vaultrotate.core.persistent_rotation_queue import (
    PersistentRotationQueue,
)

from vaultrotate.core.rotation_deferral import (
    RotationDeferralController,
)

from vaultrotate.storage.credentials import (
    CredentialStore,
)

from vaultrotate.storage.vault import Vault

from vaultrotate.ui.action_required_page import (
    ActionRequiredPage,
)

from PySide6.QtWidgets import QMessageBox


@pytest.fixture
def captcha_item():

    return ActionRequiredItem(
        intervention_id="demo-intervention",
        task_id="demo-task",
        account_id="demo-account",
        name="Demo Account",
        url="https://example.invalid",
        username="dummy-user",
        challenge=ChallengeType.CAPTCHA.value,
        category=ChallengeCategory.HUMAN_VERIFICATION.value,
        stage=ChallengeStage.LOGIN.value,
        disposition=ChallengeDisposition.DEFER.value,
        created_at=datetime.now(timezone.utc),
        is_two_factor=False,
        requires_recovery=False,
    )


@pytest.fixture
def environment(tmp_path):

    vault = Vault(tmp_path / "vault.db")
    vault.create("Dummy-Master-Password!2026")

    store = CredentialStore(vault)

    credential = Credential(
        name="CAPTCHA Demo",
        url="https://example.invalid",
        username="dummy-user",
        password="Dummy-Original-Password!2026",
    )

    store.add(credential)

    service = create_action_required_service(vault)

    interventions = service._interventions
    journal = interventions._journal
    repository = interventions._repository

    queue = PersistentRotationQueue(repository)

    task = queue.add(credential.id, 100)

    service._resumption._versions.bind(task.id)

    deferral = RotationDeferralController(
        journal,
        repository,
        interventions,
    )

    intervention = defer_owned(
        deferral,
        service._resumption._versions,
        task.id,
        ChallengeType.CAPTCHA,
        ChallengeStage.LOGIN,
        RotationMode.UNATTENDED,
    )

    yield {
        "vault": vault,
        "store": store,
        "service": service,
        "queue": queue,
        "task": task,
        "intervention": intervention,
        "interventions": interventions,
        "credential": credential,
    }

    vault.lock()


def test_captcha_classification(captcha_item):
    assert captcha_item.is_human_verification


def test_captcha_is_not_two_factor(captcha_item):
    assert not captcha_item.is_two_factor


def test_captcha_count(captcha_item):

    report = ActionRequiredReport((captcha_item,))

    assert report.human_verification_count == 1


def test_captcha_excluded_from_other(captcha_item):

    report = ActionRequiredReport((captcha_item,))

    assert report.other_count == 0


def test_captcha_filter(captcha_item):

    report = ActionRequiredReport((captcha_item,))

    assert report.filtered(
        ActionRequiredFilter.HUMAN_VERIFICATION
    ) == (captcha_item,)


def test_captcha_excluded_from_two_factor(captcha_item):

    report = ActionRequiredReport((captcha_item,))

    assert report.filtered(
        ActionRequiredFilter.TWO_FACTOR
    ) == ()


def test_captcha_excluded_from_other_filter(captcha_item):

    report = ActionRequiredReport((captcha_item,))

    assert report.filtered(
        ActionRequiredFilter.OTHER
    ) == ()


def test_captcha_search(captcha_item):

    report = ActionRequiredReport((captcha_item,))

    assert report.filtered(
        ActionRequiredFilter.HUMAN_VERIFICATION,
        search="captcha",
    ) == (captcha_item,)


def test_pre_change_captcha_resumable(captcha_item):

    item = replace(
        captcha_item,
        stage=ChallengeStage.PRE_CHANGE.value,
    )

    assert item.can_resume


def test_login_captcha_resumable(captcha_item):
    assert captcha_item.can_resume


def test_recovery_captcha_not_resumable(captcha_item):

    item = replace(
        captcha_item,
        requires_recovery=True,
    )

    assert not item.can_resume


@pytest.mark.parametrize(
    "stage",
    [
        ChallengeStage.CHANGE_SUBMISSION,
        ChallengeStage.POST_CHANGE,
        ChallengeStage.VERIFICATION,
        ChallengeStage.UNKNOWN,
    ],
)
def test_unsafe_stage_not_resumable(
    captcha_item,
    stage,
):

    item = replace(
        captcha_item,
        stage=stage.value,
    )

    assert not item.can_resume


def test_paused_item_not_resumable(captcha_item):

    item = replace(
        captcha_item,
        disposition=ChallengeDisposition.PAUSE.value,
    )

    assert not item.can_resume


def test_recovery_and_captcha_filters_overlap(
    captcha_item,
):

    item = replace(
        captcha_item,
        requires_recovery=True,
    )

    report = ActionRequiredReport((item,))

    assert report.human_verification_count == 1
    assert report.recovery_count == 1


def test_service_loads_captcha(environment):

    report = environment["service"].load()

    assert report.total == 1
    assert report.human_verification_count == 1
    assert report.two_factor_count == 0


def test_service_supports_resumption(environment):

    assert environment["service"].can_resume


def test_service_resumes_captcha(environment):

    updated = environment["service"].resume(
        environment["intervention"].id,
        confirmed=True,
    )

    assert updated.state == RotationState.PENDING

    assert environment["service"].load().total == 0


def test_service_requires_confirmation(environment):

    with pytest.raises(ActionRequiredServiceError):

        environment["service"].resume(
            environment["intervention"].id,
        )

    assert environment["service"].load().total == 1


def test_service_blocks_locked_vault(environment):

    environment["vault"].lock()

    assert not environment["service"].can_resume

    with pytest.raises(ActionRequiredServiceError):

        environment["service"].resume(
            environment["intervention"].id,
            confirmed=True,
        )


def test_service_preserves_original_password(environment):

    environment["service"].resume(
        environment["intervention"].id,
        confirmed=True,
    )

    credential = environment["store"].get(
        environment["credential"].id
    )

    assert (
        credential.password.get_secret_value()
        == "Dummy-Original-Password!2026"
    )


@pytest.fixture
def page(qtbot, environment):

    widget = ActionRequiredPage()
    qtbot.addWidget(widget)

    widget.set_service(environment["service"])
    widget.show()

    return widget


def test_gui_captcha_counter(page):

    assert page.human_verification_label.text() == "1"


def test_gui_captcha_filter(page):

    index = page.filter_combo.findText(
        ActionRequiredFilter.HUMAN_VERIFICATION.value
    )

    assert index >= 0

    page.filter_combo.setCurrentIndex(index)

    assert page.table.rowCount() == 1


def test_gui_resume_disabled_without_selection(page):

    page.table.clearSelection()

    assert not page.resume_button.isEnabled()


def test_gui_resume_enabled_with_selection(page):

    page.table.selectRow(0)

    assert page.resume_button.isEnabled()


def test_gui_clear_disables_resumption(page):

    page.table.selectRow(0)
    page.clear()

    assert not page.resume_button.isEnabled()
    assert page.human_verification_label.text() == "0"
    assert page.table.rowCount() == 0


def test_gui_cancel_preserves_intervention(
    page,
    environment,
    monkeypatch,
):

    monkeypatch.setattr(
        QMessageBox,
        "exec",
        lambda self: QMessageBox.StandardButton.No,
    )

    page.table.selectRow(0)
    page.resume_button.click()

    assert page.table.rowCount() == 1

    assert (
        environment["interventions"].pending_count()
        == 1
    )


def test_gui_confirm_resumes_rotation(
    page,
    environment,
    monkeypatch,
):

    monkeypatch.setattr(
        QMessageBox,
        "exec",
        lambda self: QMessageBox.StandardButton.Yes,
    )

    page.table.selectRow(0)
    page.resume_button.click()

    assert page.table.rowCount() == 0
    assert page.human_verification_label.text() == "0"
    assert not page.resume_button.isEnabled()

    task = environment["queue"].get(
        environment["task"].id
    )

    assert task.state == RotationState.PENDING


def test_gui_lock_during_confirmation_blocks_resume(
    page,
    environment,
    monkeypatch,
):

    def lock_during_confirmation(dialog):

        environment["vault"].lock()
        page.clear()

        return QMessageBox.StandardButton.Yes

    monkeypatch.setattr(
        QMessageBox,
        "exec",
        lock_during_confirmation,
    )

    page.table.selectRow(0)
    page.resume_button.click()

    assert not page.resume_button.isEnabled()
    assert page.table.rowCount() == 0

    environment["vault"].unlock(
        "Dummy-Master-Password!2026"
    )

    task = environment["queue"].get(
        environment["task"].id
    )

    assert task.state == RotationState.DEFERRED
