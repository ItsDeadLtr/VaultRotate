"""Shared visual language for the desktop application."""

from PySide6.QtGui import QColor, QPalette

BACKGROUND = "#0d1117"
SIDEBAR = "#161b22"
SURFACE = "#161b22"
BORDER = "#30363d"
TEXT = "#e6edf3"
MUTED = "#8b949e"
ACCENT = "#22c55e"
SUCCESS = "#22c55e"
WARNING = "#d29922"
WEAK = "#f97316"
DANGER = "#f85149"


def install_theme(app):
    """Set native control colors as well as the Qt widget stylesheet."""
    app.setStyle("Fusion")
    palette = app.palette()
    roles = {
        QPalette.ColorRole.Window: BACKGROUND,
        QPalette.ColorRole.WindowText: TEXT,
        QPalette.ColorRole.Base: SURFACE,
        QPalette.ColorRole.AlternateBase: "#21262d",
        QPalette.ColorRole.Text: TEXT,
        QPalette.ColorRole.Button: SURFACE,
        QPalette.ColorRole.ButtonText: TEXT,
        QPalette.ColorRole.Highlight: "#1b3326",
        QPalette.ColorRole.HighlightedText: TEXT,
        QPalette.ColorRole.PlaceholderText: MUTED,
        QPalette.ColorRole.ToolTipBase: SURFACE,
        QPalette.ColorRole.ToolTipText: TEXT,
        QPalette.ColorRole.Link: ACCENT,
    }
    for role, color in roles.items():
        palette.setColor(role, QColor(color))
    for role in (
        QPalette.ColorRole.WindowText,
        QPalette.ColorRole.Text,
        QPalette.ColorRole.ButtonText,
    ):
        palette.setColor(QPalette.ColorGroup.Disabled, role, QColor("#6e7681"))
    app.setPalette(palette)
    app.setStyleSheet(STYLESHEET)


STYLESHEET = """
QWidget {
    color: #e6edf3;
    font-size: 13px;
}
QMainWindow, QDialog, QWidget#workspace, QStackedWidget {
    background-color: #0d1117;
}
QLabel {
    background: transparent;
    border: none;
}
QLabel#heading {
    font-size: 28px;
    font-weight: 700;
}
QLabel#sectionHeading {
    font-size: 16px;
    font-weight: 700;
}
QLabel#subtitle, QLabel#metricCaption, QLabel#navSection {
    color: #8b949e;
}
QLabel#navSection, QLabel#projectCredit {
    color: #8b949e;
    font-size: 11px;
    font-weight: 600;
}
QLabel#brandName {
    color: #22c55e;
    font-size: 21px;
    font-weight: 700;
}
QLabel#brandAuthor {
    color: #8b949e;
    font-size: 12px;
}
QFrame#sidebar {
    background: #161b22;
    border-right: 1px solid #30363d;
}
QFrame#card, QFrame#panel {
    background: #161b22;
    border: 1px solid #30363d;
    border-radius: 12px;
}
QFrame#notice {
    background: #161b22;
    border: 1px solid #30363d;
    border-radius: 9px;
}
QLabel#metricValue {
    font-size: 28px;
    font-weight: 700;
}
QLabel#compactMetricValue {
    font-size: 24px;
    font-weight: 700;
}
QLabel#statusText {
    color: #c9d1d9;
}
QPushButton {
    background: #21262d;
    color: #e6edf3;
    border: 1px solid #30363d;
    border-radius: 7px;
    padding: 7px 13px;
    min-height: 20px;
    font-weight: 600;
    text-align: center;
}
QPushButton:hover {
    background: #30363d;
    border-color: #22c55e;
}
QPushButton:pressed {
    background: #161b22;
}
QPushButton:focus, QComboBox:focus, QLineEdit:focus,
QPlainTextEdit:focus, QSpinBox:focus {
    border: 2px solid #22c55e;
}
QPushButton:checked {
    background: #1b3326;
    border-color: #238636;
    color: #22c55e;
}
QPushButton#primary {
    background: #238636;
    border: 1px solid #238636;
    color: #ffffff;
    font-weight: 700;
}
QPushButton#primary:hover {
    background: #2ea043;
    border-color: #2ea043;
}
QPushButton#primary:pressed {
    background: #196c2e;
    border-color: #196c2e;
}
QPushButton#primary:focus {
    border: 2px solid #ffffff;
}
QPushButton#danger {
    color: #f85149;
}
QPushButton#danger:hover {
    background: #382329;
    border-color: #f85149;
}
QPushButton#navButton {
    background: transparent;
    border: 1px solid transparent;
    border-radius: 7px;
    text-align: left;
    padding: 6px 12px;
    font-weight: 500;
    color: #c9d1d9;
}
QPushButton#navButton:hover {
    background: #21262d;
    color: #e6edf3;
}
QPushButton#navButton:checked {
    background: #1b3326;
    color: #22c55e;
    border: 1px solid #1b3326;
    border-left: 3px solid #22c55e;
    padding-left: 10px;
    font-weight: 700;
}
QPushButton#navButton:focus {
    border: 2px solid #22c55e;
}
QPushButton:disabled, QPushButton#primary:disabled,
QPushButton#danger:disabled {
    background: #21262d;
    color: #6e7681;
    border: 1px solid #30363d;
}
QLineEdit, QPlainTextEdit, QSpinBox, QComboBox {
    background: #0d1117;
    color: #e6edf3;
    border: 1px solid #30363d;
    border-radius: 7px;
    padding: 7px 10px;
    min-height: 20px;
    selection-background-color: #1b3326;
    selection-color: #ffffff;
}
QPlainTextEdit {
    min-height: 54px;
}
QLineEdit:disabled, QComboBox:disabled, QSpinBox:disabled {
    color: #6e7681;
    background: #21262d;
}
QComboBox QAbstractItemView {
    background: #161b22;
    color: #e6edf3;
    border: 1px solid #30363d;
    selection-background-color: #1b3326;
    selection-color: #ffffff;
    padding: 4px;
}
QCheckBox {
    spacing: 8px;
}
QCheckBox:focus {
    color: #22c55e;
}
QCheckBox::indicator:unchecked {
    background: #0d1117;
    border: 1px solid #8b949e;
    border-radius: 3px;
    width: 14px;
    height: 14px;
}
QCheckBox::indicator:unchecked:hover {
    border-color: #22c55e;
}
QProgressBar {
    background: #21262d;
    color: #e6edf3;
    border: 1px solid #30363d;
    border-radius: 6px;
    min-height: 18px;
    text-align: center;
}
QProgressBar::chunk {
    background: #238636;
    border-radius: 5px;
}
QTableWidget {
    background: #0d1117;
    alternate-background-color: #161b22;
    border: 1px solid #30363d;
    border-radius: 9px;
    gridline-color: #30363d;
    selection-background-color: #1b3326;
    selection-color: #22c55e;
}
QHeaderView::section {
    background: #21262d;
    color: #c9d1d9;
    padding: 9px 8px;
    border: none;
    border-bottom: 1px solid #30363d;
    border-right: 1px solid #30363d;
    font-weight: 600;
}
QTableCornerButton::section {
    background: #21262d;
    border: none;
}
QTableWidget::item {
    padding: 5px 8px;
    border: none;
}
QTableWidget::item:selected {
    background: #1b3326;
    color: #22c55e;
}
QMenuBar, QMenu {
    background: #161b22;
    color: #e6edf3;
}
QMenu {
    border: 1px solid #30363d;
}
QMenuBar::item, QMenu::item {
    padding: 6px 12px;
    background: transparent;
}
QMenuBar::item:selected, QMenu::item:selected {
    background: #1b3326;
    color: #ffffff;
}
QMenu::item:disabled {
    color: #6e7681;
}
QMenu::separator {
    height: 1px;
    background: #30363d;
    margin: 4px 8px;
}
QToolTip {
    background: #21262d;
    color: #e6edf3;
    border: 1px solid #1b3326;
    padding: 5px;
}
QScrollBar:vertical, QScrollBar:horizontal {
    background: #0d1117;
    border: none;
    margin: 0;
}
QScrollBar:vertical {
    width: 12px;
}
QScrollBar:horizontal {
    height: 12px;
}
QScrollBar::handle {
    background: #30363d;
    border-radius: 5px;
    min-height: 28px;
    min-width: 28px;
}
QScrollBar::handle:hover {
    background: #6e7681;
}
QScrollBar::add-line, QScrollBar::sub-line {
    width: 0;
    height: 0;
}
QScrollBar::add-page, QScrollBar::sub-page {
    background: transparent;
}
"""
