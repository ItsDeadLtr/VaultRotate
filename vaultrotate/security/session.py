from PySide6.QtCore import (
    QObject,
    QEvent,
    QTimer,
    Signal,
)


class SessionMonitor(QObject):

    lock_requested = Signal()

    ACTIVITY_EVENTS = {
        QEvent.Type.KeyPress,
        QEvent.Type.MouseButtonPress,
        QEvent.Type.MouseMove,
        QEvent.Type.Wheel,
        QEvent.Type.TouchBegin,
    }

    def __init__(self, timeout_minutes=5, parent=None):
        super().__init__(parent)

        self.timeout_ms = timeout_minutes * 60 * 1000

        self.timer = QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(
            self.lock_requested.emit
        )

        self.active = False

    def start(self):
        self.active = True
        self.timer.start(self.timeout_ms)

    def stop(self):
        self.active = False
        self.timer.stop()

    def reset(self):
        if self.active:
            self.timer.start(self.timeout_ms)

    def eventFilter(self, watched, event):
        if event.type() in self.ACTIVITY_EVENTS:
            self.reset()

        return False
