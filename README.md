# VaultRotate by DeadLtr_

**Made with ChatGPT for Skills Studio on Handshake.**

VaultRotate is a Python/PySide6 desktop project for local credential management, password security analysis and protected password rotation workflows.

**Development status:** pre-release. The desktop includes a security dashboard,
account management, security-policy review, guided manual rotation, action
required, local rotation activity and vault settings. Website-specific
automation adapters are not implemented. Universal unattended password changes
are not available. Do not rely on this software as your sole credential store.

### Guided rotation

Choose an account in Rotation and generate or enter a unique replacement.
Authenticate to stage it in the encrypted vault **before changing the website**.
Reveal the staged value, change the password on the official website yourself,
then test a fresh login. Confirm the successful outcome in Rotation to update
the saved credential atomically. If interrupted, the staged value remains
available after reopening the vault. Only discard it after verifying the
original password still works. If the website uses a different password,
independently verify it before saving that value.

VaultRotate does not automatically log in, send credentials to websites or
bypass MFA/CAPTCHA. Existing automation policies and protected recovery
records are not bypassed. Action Required identifies staged manual changes
separately from existing protected tasks. Encrypted backups contain staged
passwords; CSV export is blocked while any manual password change is pending.
Use the updated version for vaults with pending manual changes; older versions
may not recognize this journal. Activity is local rotation history, not a
tamper-evident or complete audit log. Settings stores the idle-lock timeout
inside each encrypted vault.

## Source evaluation — macOS, Windows and Linux

Use a fresh checkout or extract the source archive. Install a trusted native
Python 3.12.16 or newer 3.12 security release where available. This evaluation
setup also accepts Python 3.12.10 or later within the 3.12 series; use the
latest security-maintained runtime for your platform.

| Platform | Run from the project folder |
| --- | --- |
| macOS Apple Silicon | `python3.12 scripts/setup_source.py` |
| Windows x64 | `py -3.12 scripts/setup_source.py` |
| Linux x64 | `python3.12 scripts/setup_source.py` |

See [BUILD.md](BUILD.md) for operating-system prerequisites. The setup
downloads exact, hash-pinned dependency wheels from PyPI, creates a new
isolated virtual environment, and runs synthetic smoke tests. It does not
install system packages, replace an existing environment, or open your normal vault.

Launch a disposable test vault:

- macOS / Linux: `.venv-source/bin/python main.py --test-vault`
- Windows: `.venv-source\Scripts\python.exe main.py --test-vault`

Use synthetic credentials only. On normal exit the temporary test vault is
removed; exports or backups saved elsewhere are not removed. The regular
vault path is unchanged.

This is a source evaluation, not a signed installer or production release.
Qt 6.12.1 remains affected by
[CVE-2026-124650](https://www.qt.io/blog/security-advisory-cve-2026-124650-qt).
Do not load untrusted fonts; a fixed Qt build and release review remain
required. Native frozen binary redistribution remains on hold.

## Development

Use Python 3.12 in a virtual environment. See [BUILD.md](BUILD.md) for setup and testing, [SECURITY.md](SECURITY.md) for reporting, and [PRIVACY.md](PRIVACY.md) for data handling.

Licensed under MIT; see LICENSE.
