from PySide6.QtWidgets import QMessageBox


def confirm_breach_scan(parent) -> bool:
    answer = QMessageBox.question(
        parent,
        "Online Breach Scan",
        "VaultRotate will contact Have I Been Pwned "
        "to check for known compromised passwords.\n\n"
        "The first five hexadecimal characters of each "
        "password's SHA-1 hash will be transmitted.\n\n"
        "Your plaintext passwords, complete hashes, "
        "usernames and website addresses will not "
        "be transmitted.\n\n"
        "The service may observe your IP address, "
        "query timing and hash prefixes.\n\n"
        "Continue with online breach scanning?",
        QMessageBox.StandardButton.Yes
        | QMessageBox.StandardButton.No,
        QMessageBox.StandardButton.No,
    )

    return answer == QMessageBox.StandardButton.Yes
