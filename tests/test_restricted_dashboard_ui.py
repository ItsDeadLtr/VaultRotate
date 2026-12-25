from datetime import datetime, timezone
from unittest.mock import Mock

import pytest

from PySide6.QtCore import Qt

from vaultrotate.core.action_required import (
    ActionRequiredFilter,
    ActionRequiredItem,
    ActionRequiredReport,
)

from vaultrotate.ui.action_required_page import (
    ActionRequiredPage,
)


def create_item(
    account_id,
    name,
    url,
    *,
    restricted=False,
    manual_only=False,
    intervention_id=None,
    task_id=None,
    two_factor=False,
    recovery=False,
):

    return ActionRequiredItem(
        intervention_id=intervention_id,
        task_id=task_id,
        account_id=account_id,
        name=name,
        url=url,
        username="dummy-user",
        challenge=(
            "Account access restriction"
            if restricted
            else "Manual rotation required"
        ),
        category=(
            "Restricted Accounts"
            if restricted
            else "Manual Rotation Only"
        ),
        stage="During login",
        disposition="Manual rotation only",
        created_at=datetime.now(timezone.utc),
        is_two_factor=two_factor,
        requires_recovery=recovery,
        is_restricted=restricted,
        manual_only=manual_only or restricted,
        restriction_reason=(
            "Mandatory restricted domain"
            if restricted
            else "Unsupported website"
        ),
        account_category=(
            "Banking"
            if restricted
            else "General account"
        ),
    )


@pytest.fixture
def report():

    return ActionRequiredReport(
        items=(
            create_item(
                "bank-account",
                "Dummy Bank",
                "https://chase.com",
                restricted=True,
            ),
            create_item(
                "government-account",
                "Dummy Government",
                "https://irs.gov",
                restricted=True,
            ),
            create_item(
                "unsupported-account",
                "Dummy Website",
                "https://example.com",
                manual_only=True,
            ),
        )
    )


@pytest.fixture
def service(report):

    instance = Mock()

    instance.load.return_value = report

    instance.can_resume = True

    return instance


@pytest.fixture
def page(qtbot, service):

    widget = ActionRequiredPage()

    qtbot.addWidget(widget)

    widget.set_service(service)

    return widget


def select_filter(page, category):

    index = page.filter_combo.findText(
        category.value
    )

    assert index >= 0

    page.filter_combo.setCurrentIndex(index)


def select_account(page, account_id):

    expected = f"account:{account_id}"

    for row in range(page.table.rowCount()):

        cell = page.table.item(row, 0)

        if (
            cell.data(Qt.ItemDataRole.UserRole)
            == expected
        ):

            page.table.selectRow(row)

            page._update_resume_button()

            return

    raise AssertionError(
        "Requested account was not found."
    )


def test_dashboard_has_nine_columns(page):

    assert page.table.columnCount() == 9


def test_restricted_metric(page):

    assert page.restricted_label.text() == "2"


def test_manual_only_metric(page):

    assert page.manual_only_label.text() == "1"


def test_total_metric(page):

    assert page.total_label.text() == "3"


def test_restricted_filter_exists(page):

    assert page.filter_combo.findText(
        "Restricted Accounts"
    ) >= 0


def test_manual_only_filter_exists(page):

    assert page.filter_combo.findText(
        "Manual Rotation Only"
    ) >= 0


def test_restricted_filter(page):

    select_filter(
        page,
        ActionRequiredFilter.RESTRICTED,
    )

    assert page.table.rowCount() == 2


def test_manual_only_filter(page):

    select_filter(
        page,
        ActionRequiredFilter.MANUAL_ONLY,
    )

    assert page.table.rowCount() == 1

    assert (
        page.table.item(0, 0).text()
        == "Dummy Website"
    )


def test_restriction_reason_column(page):

    assert (
        page.table.horizontalHeaderItem(8).text()
        == "Restriction Reason"
    )


def test_account_category_column(page):

    assert (
        page.table.horizontalHeaderItem(7).text()
        == "Account Type"
    )


@pytest.mark.parametrize(
    "query, expected",
    [
        ("BANKING", 2),
        ("mandatory restricted domain", 2),
        ("chase.com", 1),
        ("irs.gov", 1),
        ("unsupported website", 1),
        ("dummy-user", 3),
    ],
)
def test_restriction_search(
    page,
    query,
    expected,
):

    page.search_input.setText(query)

    assert page.table.rowCount() == expected


@pytest.mark.parametrize(
    "account_id",
    [
        "bank-account",
        "government-account",
        "unsupported-account",
    ],
)
def test_unique_account_selection(
    page,
    account_id,
):

    select_account(page, account_id)

    selected = page._selected_item()

    assert selected is not None

    assert selected.account_id == account_id


@pytest.mark.parametrize(
    "account_id",
    [
        "bank-account",
        "government-account",
        "unsupported-account",
    ],
)
def test_manual_accounts_cannot_resume(
    page,
    service,
    account_id,
):

    select_account(page, account_id)

    assert not page.resume_button.isEnabled()

    page._resume_selected()

    service.resume.assert_not_called()


def test_restricted_intervention_cannot_resume(
    page,
    service,
):

    item = create_item(
        "legacy-bank",
        "Legacy Bank",
        "https://chase.com",
        restricted=True,
        intervention_id="legacy-intervention",
        task_id="legacy-task",
        two_factor=True,
    )

    service.load.return_value = ActionRequiredReport(
        items=(item,)
    )

    page.refresh()

    page.table.selectRow(0)

    page._update_resume_button()

    assert not page.resume_button.isEnabled()

    assert page._selected_item() == item

    page._resume_selected()

    service.resume.assert_not_called()


def test_sorting_preserves_account_identity(page):

    page.table.sortItems(
        0,
        Qt.SortOrder.DescendingOrder,
    )

    select_account(
        page,
        "government-account",
    )

    assert (
        page._selected_item().account_id
        == "government-account"
    )


def test_dashboard_clear_removes_restricted_data(page):

    page.clear()

    assert page.table.rowCount() == 0

    assert page.restricted_label.text() == "0"

    assert page.manual_only_label.text() == "0"

    assert page.total_label.text() == "0"

    assert page._report.items == ()

    assert page._service is None

    assert not page.resume_button.isEnabled()


def test_dashboard_failure_clears_restricted_data(
    page,
    service,
):

    service.load.side_effect = RuntimeError(
        "Simulated failure."
    )

    page.refresh()

    assert page.table.rowCount() == 0

    assert page.restricted_label.text() == "0"

    assert page.manual_only_label.text() == "0"

    assert not page.resume_button.isEnabled()

    assert "Unable to load" in (
        page.status_label.text()
    )


def test_restricted_tooltip(page):

    select_account(
        page,
        "bank-account",
    )

    row = page.table.currentRow()

    tooltip = page.table.item(
        row,
        0,
    ).toolTip()

    assert "prohibited" in tooltip


def test_metrics_preserved_during_filtering(page):

    select_filter(
        page,
        ActionRequiredFilter.RESTRICTED,
    )

    assert page.restricted_label.text() == "2"

    assert page.manual_only_label.text() == "1"

    assert page.total_label.text() == "3"


def test_clear_resets_search_and_filter(page):

    select_filter(
        page,
        ActionRequiredFilter.RESTRICTED,
    )

    page.search_input.setText("bank")

    page.clear()

    assert page.search_input.text() == ""

    assert page.filter_combo.currentIndex() == 0


def test_refresh_restores_dashboard(
    page,
    service,
):

    page.clear()

    page.set_service(service)

    assert page.table.rowCount() == 3

    assert page.restricted_label.text() == "2"

    assert page.manual_only_label.text() == "1"
