from threading import Event

from PySide6.QtCore import QThread, Signal

from vaultrotate.security.security_analysis import (
    analyze_credentials,
)
from vaultrotate.security.breach_cache import BreachCache


class ScanCancelled(Exception):
    pass


class ScanWorker(QThread):

    completed = Signal(object)
    failed = Signal(str)
    cancelled = Signal()
    progress = Signal(int, int)

    def __init__(
        self,
        credentials,
        *,
        include_breach=False,
        fetcher=None,
        parent=None,
    ):
        super().__init__(parent)

        self._credentials = tuple(credentials)
        self._include_breach = include_breach
        self._fetcher = fetcher
        self._cancel_event = Event()

    def cancel(self):
        self._cancel_event.set()

    def check_cancelled(self):
        if self._cancel_event.is_set():
            raise ScanCancelled()

    def update_progress(self, current, total):
        self.check_cancelled()
        self.progress.emit(current, total)

    def run(self):
        try:
            self.check_cancelled()

            with BreachCache(
                fetcher=self._fetcher
            ) as cache:

                report = analyze_credentials(
                    self._credentials,
                    include_breach=self._include_breach,
                    fetcher=cache.fetch,
                    progress_callback=self.update_progress,
                    cancellation_callback=self.check_cancelled,
                )

                self.check_cancelled()

            self.completed.emit(report)

        except ScanCancelled:
            self.cancelled.emit()

        except Exception:
            self.failed.emit(
                "Unable to complete security analysis."
            )

        finally:
            self._credentials = ()
            self._fetcher = None
