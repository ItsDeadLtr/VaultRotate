"""Small reusable, presentation-only widgets."""

from pathlib import Path

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap
from PySide6.QtWidgets import QApplication, QFrame, QHBoxLayout, QLabel, QVBoxLayout

from vaultrotate.ui.theme import ACCENT, MUTED, SIDEBAR, TEXT


def brand_mark(size=42):
    mark = QLabel()
    mark.setFixedSize(size, size)
    image = QPixmap(str(
        Path(__file__).resolve().parents[1] / "assets" / "vaultrotate.png"
    ))
    scale = mark.devicePixelRatioF()
    pixels = round(size * scale)
    scaled = image.scaled(
        pixels, pixels,
        Qt.AspectRatioMode.KeepAspectRatio,
        Qt.TransformationMode.SmoothTransformation,
    )
    scaled.setDevicePixelRatio(scale)
    mark.setPixmap(scaled)
    mark.setAlignment(Qt.AlignmentFlag.AlignCenter)
    return mark


def brand_header(size=42):
    row = QHBoxLayout()
    row.setSpacing(10)
    row.addWidget(brand_mark(size))
    labels = QVBoxLayout()
    labels.setSpacing(1)
    name = QLabel("VaultRotate")
    name.setObjectName("brandName")
    author = QLabel("by DeadLtr_")
    author.setObjectName("brandAuthor")
    labels.addWidget(name)
    labels.addWidget(author)
    row.addLayout(labels, 1)
    return row


def navigation_icon(name, size=18):
    """Draw small, high-DPI line icons without adding an icon dependency."""
    icon = QIcon()
    screen = QApplication.primaryScreen()
    scale = screen.devicePixelRatio() if screen is not None else 1.0
    for state, color in ((QIcon.State.Off, MUTED), (QIcon.State.On, ACCENT)):
        pixels = round(size * scale)
        image = QPixmap(pixels, pixels)
        image.setDevicePixelRatio(scale)
        image.fill(Qt.GlobalColor.transparent)
        painter = QPainter(image)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        pen = QPen(QColor(color), 1.5)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
        painter.setPen(pen)
        painter.scale(size / 18, size / 18)

        def line(*points):
            path = QPainterPath(QPointF(*points[0]))
            for point in points[1:]:
                path.lineTo(QPointF(*point))
            painter.drawPath(path)

        if name == "Dashboard":
            for x, y in ((2, 2), (10, 2), (2, 10), (10, 10)):
                painter.drawRoundedRect(QRectF(x, y, 6, 6), 1.2, 1.2)
        elif name == "Accounts":
            painter.drawRoundedRect(QRectF(2, 3, 14, 12), 2, 2)
            painter.drawEllipse(QRectF(4.5, 5.5, 4, 4))
            painter.drawArc(QRectF(4, 9.5, 5, 5), 0, 180 * 16)
            line((11, 7), (14, 7))
            line((11, 10), (14, 10))
        elif name == "Action Required":
            line((9, 2), (16, 15), (2, 15), (9, 2))
            line((9, 7), (9, 10))
            painter.drawPoint(QPointF(9, 12.5))
        elif name == "Security":
            line((9, 2), (15, 5), (15, 10), (13, 13), (9, 16),
                 (5, 13), (3, 10), (3, 5), (9, 2))
            line((6, 9), (8.3, 11), (12, 7))
        elif name == "Rotation":
            painter.drawArc(QRectF(3, 3, 12, 12), 20 * 16, 145 * 16)
            painter.drawArc(QRectF(3, 3, 12, 12), 200 * 16, 145 * 16)
            line((15, 2), (15, 6), (11, 6))
            line((3, 16), (3, 12), (7, 12))
        elif name == "Activity":
            line((1.5, 10), (5, 10), (7, 4), (10, 14), (12, 8), (16.5, 8))
        elif name == "Settings":
            for y, x in ((4, 6), (9, 12), (14, 8)):
                line((2, y), (16, y))
                painter.setBrush(QColor(SIDEBAR))
                painter.drawEllipse(QRectF(x - 2, y - 2, 4, 4))
                painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.end()
        icon.addPixmap(image, QIcon.Mode.Normal, state)
    return icon


def metric_card(title, value="—", color=TEXT):
    card = QFrame()
    card.setObjectName("card")
    layout = QVBoxLayout(card)
    layout.setContentsMargins(13, 9, 13, 9)
    layout.setSpacing(3)
    caption = QLabel(title)
    caption.setObjectName("metricCaption")
    caption.setWordWrap(True)
    number = QLabel(value)
    number.setObjectName("metricValue")
    number.setProperty("metricTone", color)
    set_metric_value(number, value)
    layout.addWidget(caption)
    layout.addWidget(number)
    layout.addStretch()
    return card, number


def set_metric_value(label, value):
    """Unknown and zero metrics are neutral; only nonzero findings use accents."""
    text = str(value)
    label.setText(text)
    if text == "—":
        color = MUTED
    elif text == "0":
        color = TEXT
    else:
        color = label.property("metricTone")
    label.setStyleSheet(f"color: {color};")


def polish_table(table):
    """Keep cells readable without changing selection or sorting semantics."""
    table.setShowGrid(False)
    table.setWordWrap(False)
    table.verticalHeader().setDefaultSectionSize(36)
    table.horizontalHeader().setDefaultAlignment(
        Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
    )
    table.horizontalHeader().setMinimumSectionSize(65)
