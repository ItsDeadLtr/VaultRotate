from datetime import datetime, timezone

import pytest

from vaultrotate.core.action_required import (
    ActionRequiredFilter,
    ActionRequiredItem,
    ActionRequiredReport,
)

from vaultrotate.ui.action_required_page import (
    ActionRequiredPage,
)


def make_item(
    name="Demo Account",
    *,
    two_factor=True,
    recovery=False,
):

    return ActionRequiredItem(
        intervention_id=f"{name}-intervention",
        task_id=f"{name}-task",
        account_id=f"{name}-account",
        name=name,
        url="https://example.invalid",
        username="dummy-user",
        challenge=(
            "Authenticator app"
            if two_factor
            else "CAPTCHA"
        ),
        category=(
            "2FA Required"
            if two_factor
            else "Human Verification"
        ),
        stage="During login",
        disposition="Defer account",
        created_at=datetime.now(
            timezone.utc
        ),
        is_two_factor=two_factor,
        requires_recovery=recovery,
    )


@pytest.fixture
def report():

    return ActionRequiredReport(
        items=(
            make_item("Demo Email"),
            make_item("Demo Gaming"),
            make_item(
                "Demo Shopping",
                two_factor=False,
            ),
            make_item(
                "Demo Recovery",
                two_factor=False,
                recovery=True,
            ),
        )
    )


class FakeService:

    def __init__(self, report):

        self.report = report

        self.calls = 0

        self.fail = False

    def load(self):

        self.calls += 1

        if self.fail:

            raise RuntimeError(
                "Simulated load failure."
            )

        return self.report


def test_empty_report():

    report = ActionRequiredReport(
        items=()
    )

    assert report.total == 0
    assert report.two_factor_count == 0
    assert report.recovery_count == 0
    assert report.other_count == 0


def test_report_counts(report):

    assert report.total == 4
    assert report.two_factor_count == 2
    assert report.human_verification_count == 2
    assert report.recovery_count == 1
    assert report.other_count == 0


def test_all_actions_filter(report):

    assert len(report.filtered()) == 4


def test_two_factor_filter(report):

    results = report.filtered(
        ActionRequiredFilter.TWO_FACTOR
    )

    assert len(results) == 2

    assert all(
        item.is_two_factor
        for item in results
    )


def test_recovery_filter(report):

    results = report.filtered(
        ActionRequiredFilter.RECOVERY
    )

    assert len(results) == 1
    assert results[0].requires_recovery


def test_other_actions_filter(report):

    results = report.filtered(
        ActionRequiredFilter.OTHER
    )

    assert len(results) == 0

    human_verification = report.filtered(
        ActionRequiredFilter.HUMAN_VERIFICATION
    )

    assert len(human_verification) == 2
    assert any(item.name == "Demo Shopping" for item in human_verification)
    assert all(item.is_human_verification for item in human_verification)
    assert sum(item.requires_recovery for item in human_verification) == 1


def test_case_insensitive_search(report):

    results = report.filtered(
        search="EMAIL"
    )

    assert len(results) == 1
    assert results[0].name == "Demo Email"


def test_website_search(report):

    assert len(
        report.filtered(
            search="example.invalid"
        )
    ) == 4


def test_username_search(report):

    assert len(
        report.filtered(
            search="dummy-user"
        )
    ) == 4


def test_challenge_search(report):

    assert len(
        report.filtered(
            search="authenticator"
        )
    ) == 2


def test_combined_filter_and_search(report):

    results = report.filtered(
        ActionRequiredFilter.TWO_FACTOR,
        search="gaming",
    )

    assert len(results) == 1
    assert results[0].name == "Demo Gaming"


def test_search_whitespace(report):

    assert len(
        report.filtered(
            search="  gaming  "
        )
    ) == 1


def test_no_matching_results(report):

    assert report.filtered(
        search="nonexistent"
    ) == ()


def test_invalid_filter(report):

    with pytest.raises(ValueError):

        report.filtered("unknown")


def test_invalid_search(report):

    with pytest.raises(ValueError):

        report.filtered(search=None)


def test_dashboard_initial_state(qtbot):

    page = ActionRequiredPage()

    qtbot.addWidget(page)

    assert page.table.rowCount() == 0

    assert page.total_label.text() == "0"

    assert not page.refresh_button.isEnabled()


def test_dashboard_load(qtbot, report):

    page = ActionRequiredPage()

    qtbot.addWidget(page)

    page.set_service(
        FakeService(report)
    )

    assert page.table.rowCount() == 4
    assert page.total_label.text() == "4"
    assert page.two_factor_label.text() == "2"
    assert page.human_verification_label.text() == "2"
    assert page.recovery_label.text() == "1"
    assert page.other_label.text() == "0"


def test_dashboard_search(qtbot, report):

    page = ActionRequiredPage()

    qtbot.addWidget(page)

    page.set_service(
        FakeService(report)
    )

    page.search_input.setText(
        "gaming"
    )

    assert page.table.rowCount() == 1

    assert (
        page.table.item(0, 0).text()
        == "Demo Gaming"
    )


def test_dashboard_two_factor_filter(
    qtbot,
    report,
):

    page = ActionRequiredPage()

    qtbot.addWidget(page)

    page.set_service(
        FakeService(report)
    )

    page.filter_combo.setCurrentIndex(1)

    assert page.table.rowCount() == 2


def test_dashboard_recovery_filter(qtbot, report):

    page = ActionRequiredPage()

    qtbot.addWidget(page)

    page.set_service(
        FakeService(report)
    )

    index = page.filter_combo.findText(
        ActionRequiredFilter.RECOVERY.value
    )

    assert index >= 0

    page.filter_combo.setCurrentIndex(index)

    assert page.table.rowCount() == 1

    assert (
        ActionRequiredFilter(
            page.filter_combo.currentData()
        )
        == ActionRequiredFilter.RECOVERY
    )


def test_dashboard_other_actions_filter(
    qtbot,
    report,
):

    page = ActionRequiredPage()

    qtbot.addWidget(page)

    page.set_service(
        FakeService(report)
    )

    page.filter_combo.setCurrentIndex(3)

    assert page.table.rowCount() == 1


def test_dashboard_refresh(qtbot, report):

    page = ActionRequiredPage()

    qtbot.addWidget(page)

    service = FakeService(report)

    page.set_service(service)

    assert service.calls == 1

    page.refresh()

    assert service.calls == 2


def test_dashboard_empty_filter_result(
    qtbot,
    report,
):

    page = ActionRequiredPage()

    qtbot.addWidget(page)

    page.set_service(
        FakeService(report)
    )

    page.search_input.setText(
        "nonexistent"
    )

    assert page.table.rowCount() == 0

    assert "No accounts match" in (
        page.status_label.text()
    )


def test_dashboard_clear_removes_data(
    qtbot,
    report,
):

    page = ActionRequiredPage()

    qtbot.addWidget(page)

    page.set_service(
        FakeService(report)
    )

    page.search_input.setText(
        "dummy-user"
    )

    page.clear()

    assert page.table.rowCount() == 0

    assert page.total_label.text() == "0"

    assert page.search_input.text() == ""

    assert page.filter_combo.currentIndex() == 0

    assert not page.refresh_button.isEnabled()

    assert page._service is None

    assert page._report.items == ()


def test_dashboard_load_failure_clears_data(
    qtbot,
    report,
):

    page = ActionRequiredPage()

    qtbot.addWidget(page)

    service = FakeService(report)

    page.set_service(service)

    service.fail = True

    page.refresh()

    assert page.table.rowCount() == 0

    assert page.total_label.text() == "0"

    assert "Unable to load" in (
        page.status_label.text()
    )


def test_dashboard_refresh_updates_counts(
    qtbot,
    report,
):

    page = ActionRequiredPage()

    qtbot.addWidget(page)

    service = FakeService(report)

    page.set_service(service)

    service.report = ActionRequiredReport(
        items=()
    )

    page.refresh()

    assert page.table.rowCount() == 0

    assert page.total_label.text() == "0"
