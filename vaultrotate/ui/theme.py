STYLESHEET = """
QMainWindow, QWidget {
    background-color: #0d1117;
    color: #e6edf3;
    font-family: Arial;
    font-size: 13px;
}

QFrame#sidebar {
    background-color: #161b22;
    border-right: 1px solid #30363d;
}

QFrame#card {
    background-color: #161b22;
    border: 1px solid #30363d;
    border-radius: 10px;
}

QLabel#heading {
    font-size: 28px;
    font-weight: bold;
}

QLabel#subtitle {
    color: #8b949e;
}

QPushButton {
    background-color: #21262d;
    border: 1px solid #30363d;
    border-radius: 7px;
    padding: 12px;
    text-align: left;
}

QPushButton:hover {
    background-color: #30363d;
    border-color: #22c55e;
}

QPushButton:checked {
    background-color: #1b3326;
    color: #22c55e;
    border-color: #238636;
}

QPushButton#primary {
    background-color: #238636;
    color: white;
    font-weight: bold;
    text-align: center;
}

QPushButton:disabled {
    background-color: #21262d;
    color: #6e7681;
}

QProgressBar {
    background-color: #21262d;
    border: none;
    border-radius: 5px;
    text-align: center;
    min-height: 12px;
}

QProgressBar::chunk {
    background-color: #22c55e;
    border-radius: 5px;
}
"""

STYLESHEET += """
QLineEdit {
    background-color: #161b22;
    border: 1px solid #30363d;
    border-radius: 7px;
    padding: 12px;
    color: #e6edf3;
    selection-background-color: #238636;
}

QLineEdit:focus {
    border: 1px solid #22c55e;
}
"""

STYLESHEET += """
QTableWidget {
    background-color: #0d1117;
    alternate-background-color: #161b22;
    border: 1px solid #30363d;
    border-radius: 8px;
    gridline-color: #30363d;
    selection-background-color: #1b3326;
    selection-color: #22c55e;
}

QHeaderView::section {
    background-color: #161b22;
    color: #e6edf3;
    padding: 12px;
    border: none;
    border-bottom: 1px solid #30363d;
    font-weight: bold;
}

QTableWidget::item {
    padding: 8px;
}
"""
