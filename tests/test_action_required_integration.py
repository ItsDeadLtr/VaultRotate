from owned_rotation_helpers import defer_owned

import sqlite3

import pytest

from vaultrotate.core.models import Credential

from vaultrotate.core.authentication_challenge import (
    ChallengeType,
    ChallengeStage,
    RotationMode,
)

from vaultrotate.core.action_required import (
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

from vaultrotate.storage.vault import Vault

from vaultrotate.storage.credentials import (
    CredentialStore,
)

from vaultrotate.ui.main_window import MainWindow


MASTER = "Dummy-Master-Password!2026"
PASSWORD = "Dummy-Account-Password!2026"


@pytest.fixture
def environment(tmp_path):

    path = tmp_path / "vault.db"

    vault = Vault(path)

    vault.create(MASTER)

    service = create_action_required_service(
        vault
    )

    interventions = service._interventions

    journal = interventions._journal

    repository = interventions._repository

    queue = PersistentRotationQueue(
        repository
    )

    deferral = RotationDeferralController(
        journal,
        repository,
        interventions,
    )

    yield {
        "vault": vault,
        "path": path,
        "service": service,
        "store": CredentialStore(vault),
        "queue": queue,
        "deferral": deferral,
        "interventions": interventions,
    }

    vault.lock()


def add_deferred_account(
    environment,
    name="demo",
    challenge=ChallengeType.TOTP,
):

    credential = Credential(
        name=name,
        url=f"https://{name}.example.invalid",
        username=f"{name}-user",
        password=PASSWORD,
    )

    environment["store"].add(
        credential
    )

    task = environment["queue"].add(
        credential.id,
        100,
    )

    intervention = defer_owned(
        environment["deferral"],
        environment["service"]._resumption._versions,
        task.id,
        challenge,
        ChallengeStage.LOGIN,
        RotationMode.UNATTENDED,
    )

    return credential, task, intervention


def test_factory_empty_vault(environment):

    report = environment["service"].load()

    assert report.total == 0


def test_factory_locked_vault_rejected(environment):

    environment["vault"].lock()

    with pytest.raises(PermissionError):

        create_action_required_service(
            environment["vault"]
        )


def test_real_intervention_loaded(environment):

    credential, task, intervention = (
        add_deferred_account(environment)
    )

    report = environment["service"].load()

    assert report.total == 1

    item = report.items[0]

    assert item.account_id == credential.id
    assert item.task_id == task.id
    assert item.intervention_id == intervention.id

    assert item.name == credential.name
    assert item.url == credential.url
    assert item.username == credential.username


def test_real_two_factor_count(environment):

    add_deferred_account(
        environment,
        "email",
        ChallengeType.TOTP,
    )

    add_deferred_account(
        environment,
        "gaming",
        ChallengeType.SMS,
    )

    add_deferred_account(
        environment,
        "shopping",
        ChallengeType.CAPTCHA,
    )

    report = environment["service"].load()

    assert report.total == 3
    assert report.two_factor_count == 2
    assert report.human_verification_count == 1
    assert report.other_count == 0
    assert report.recovery_count == 0


def test_real_two_factor_filter(environment):

    add_deferred_account(
        environment,
        "email",
    )

    add_deferred_account(
        environment,
        "shopping",
        ChallengeType.CAPTCHA,
    )

    report = environment["service"].load()

    filtered = report.filtered(
        ActionRequiredFilter.TWO_FACTOR
    )

    assert len(filtered) == 1

    assert filtered[0].name == "email"


def test_real_search(environment):

    add_deferred_account(
        environment,
        "gaming",
    )

    report = environment["service"].load()

    assert len(
        report.filtered(
            search="GAMING-USER"
        )
    ) == 1


def test_pending_account_not_displayed(environment):

    credential = Credential(
        name="Pending account",
        url="https://example.invalid",
        username="dummy-user",
        password=PASSWORD,
    )

    environment["store"].add(
        credential
    )

    environment["queue"].add(
        credential.id,
        100,
    )

    assert (
        environment["service"].load().total
        == 0
    )


def test_report_excludes_passwords(environment):

    add_deferred_account(
        environment
    )

    report = environment["service"].load()

    assert PASSWORD not in repr(report)

    assert MASTER not in repr(report)


def test_locked_service_rejected(environment):

    add_deferred_account(
        environment
    )

    environment["vault"].lock()

    with pytest.raises(
        ActionRequiredServiceError
    ):

        environment["service"].load()


def test_factory_preserves_interventions(environment):

    add_deferred_account(
        environment
    )

    reopened_service = (
        create_action_required_service(
            environment["vault"]
        )
    )

    assert reopened_service.load().total == 1


def test_intervention_persists_after_restart(
    environment,
):

    add_deferred_account(
        environment
    )

    environment["vault"].lock()

    reopened = Vault(
        environment["path"]
    )

    reopened.unlock(MASTER)

    try:

        service = create_action_required_service(
            reopened
        )

        assert service.load().total == 1

    finally:

        reopened.lock()


def test_corrupted_intervention_rejected(
    environment,
):

    add_deferred_account(
        environment
    )

    with sqlite3.connect(
        environment["path"]
    ) as connection:

        connection.execute(
            """
            UPDATE authentication_interventions
            SET encrypted_data = ?
            """,
            (b"invalid",),
        )

    with pytest.raises(
        ActionRequiredServiceError
    ):

        environment["service"].load()


def test_missing_account_rejected(environment):

    credential, _, _ = (
        add_deferred_account(environment)
    )

    with sqlite3.connect(
        environment["path"]
    ) as connection:

        connection.execute(
            "DELETE FROM credentials WHERE id = ?",
            (credential.id,),
        )

    with pytest.raises(
        ActionRequiredServiceError
    ):

        environment["service"].load()


def test_main_window_navigation(qtbot):

    window = MainWindow()

    qtbot.addWidget(window)

    assert window.pages.count() == 7

    assert (
        window.navigation.button(4).text()
        == "Action Required"
    )

    assert (
        window.pages.widget(4)
        is window.action_required_page
    )


def test_main_window_action_required_navigation(
    qtbot,
):

    window = MainWindow()

    qtbot.addWidget(window)

    window.navigation.button(4).click()

    assert (
        window.pages.currentWidget()
        is window.action_required_page
    )


def test_main_window_real_dashboard(
    qtbot,
    environment,
):

    add_deferred_account(
        environment
    )

    window = MainWindow()

    qtbot.addWidget(window)

    window.load_action_required(
        environment["vault"]
    )

    window.navigation.button(4).click()

    assert (
        window.action_required_page
        .table.rowCount() == 1
    )

    assert (
        window.action_required_page
        .two_factor_label.text() == "1"
    )


def test_navigation_refreshes_interventions(
    qtbot,
    environment,
):

    window = MainWindow()

    qtbot.addWidget(window)

    window.load_action_required(
        environment["vault"]
    )

    assert (
        window.action_required_page
        .table.rowCount() == 0
    )

    add_deferred_account(
        environment
    )

    window.navigation.button(4).click()

    assert (
        window.action_required_page
        .table.rowCount() == 1
    )


def test_dashboard_privacy_clear(
    qtbot,
    environment,
):

    add_deferred_account(
        environment
    )

    window = MainWindow()

    qtbot.addWidget(window)

    window.load_action_required(
        environment["vault"]
    )

    window.action_required_page.clear()

    environment["vault"].lock()

    page = window.action_required_page

    assert page.table.rowCount() == 0
    assert page.total_label.text() == "0"
    assert page.two_factor_label.text() == "0"
    assert page._service is None
    assert page._report.items == ()


def test_dashboard_restored_after_unlock(
    qtbot,
    environment,
):

    add_deferred_account(
        environment
    )

    window = MainWindow()

    qtbot.addWidget(window)

    window.load_action_required(
        environment["vault"]
    )

    window.action_required_page.clear()

    environment["vault"].lock()

    environment["vault"].unlock(MASTER)

    window.load_action_required(
        environment["vault"]
    )

    assert (
        window.action_required_page
        .table.rowCount() == 1
    )


def test_dashboard_initialization_failure(
    qtbot,
    environment,
):

    window = MainWindow()

    qtbot.addWidget(window)

    environment["vault"].lock()

    window.load_action_required(
        environment["vault"]
    )

    assert (
        window.action_required_page
        .table.rowCount() == 0
    )

    assert (
        "Unable to initialize"
        in window.action_required_page
        .status_label.text()
    )


def test_dashboard_corruption_clears_table(
    qtbot,
    environment,
):

    add_deferred_account(
        environment
    )

    window = MainWindow()

    qtbot.addWidget(window)

    window.load_action_required(
        environment["vault"]
    )

    with sqlite3.connect(
        environment["path"]
    ) as connection:

        connection.execute(
            """
            UPDATE authentication_interventions
            SET encrypted_data = ?
            """,
            (b"invalid",),
        )

    window.action_required_page.refresh()

    assert (
        window.action_required_page
        .table.rowCount() == 0
    )

    assert (
        "Unable to load"
        in window.action_required_page
        .status_label.text()
    )
