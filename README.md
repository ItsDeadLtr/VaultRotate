# VaultRotate by DeadLtr_

**Made with ChatGPT for Skills Studio on Handshake.**

VaultRotate is a Python/PySide6 desktop project for local credential management, password security analysis and protected password rotation workflows.

**Development status:** pre-release. The source snapshot contains rotation scheduling, execution ownership, recovery and intervention infrastructure. Website-specific adapters are not implemented in this snapshot. Universal unattended password changes are not available. Do not rely on this software as your sole credential store.

## Apple Silicon macOS — source-based development setup

With a trusted native Python 3.12.16 or newer 3.12 security release installed,
run `bash scripts/setup_macos_source.sh` from a fresh source checkout.
The script creates an isolated virtual environment, installs version-pinned
wheels directly via PyPI, runs dependency checks and a synthetic vault smoke
test, and does not access your existing vault. See [BUILD.md](BUILD.md) for
limitations and the launch command.

This is not a notarized application, and no paid Developer ID membership is
required for this local source-based development workflow. Public frozen
binary distribution remains subject to the outstanding release review.

## Development

Use Python 3.12 in a virtual environment. See [BUILD.md](BUILD.md) for setup and testing, [SECURITY.md](SECURITY.md) for reporting, and [PRIVACY.md](PRIVACY.md) for data handling.

Licensed under MIT; see LICENSE.
