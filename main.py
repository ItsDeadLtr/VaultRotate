import sys

from PySide6.QtWidgets import QApplication
from vaultrotate.ui.main_window import MainWindow


def main():
    app = QApplication(sys.argv)
    app.setApplicationName("VaultRotate")
    app.setApplicationDisplayName("VaultRotate by DeadLtr_")
    app.setOrganizationName("DeadLtr_")
    app.setApplicationVersion("0.1.0")
    app.setStyle("Fusion")

    window = MainWindow()
    window.show()

    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
