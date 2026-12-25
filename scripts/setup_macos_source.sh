#!/bin/bash
# Set up a local source checkout; no system installs or existing vault access.
set -euo pipefail

project="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$project"
if [[ "$(uname -s)" != Darwin || "$(uname -m)" != arm64 ]]; then
    echo "This setup helper is for Apple Silicon macOS." >&2
    exit 1
fi
python="${VAULTROTATE_PYTHON:-python3.12}"
if ! command -v "$python" >/dev/null 2>&1; then
    echo "Install a supported native Python 3.12 from a trusted provider first." >&2
    exit 1
fi
"$python" -I -c 'import platform, sys; sys.exit(0 if sys.version_info[:2] == (3, 12) and sys.version_info[:3] >= (3, 12, 16) and platform.machine() == "arm64" else "Use native Python 3.12.16 or a newer 3.12 security release")'

venv="$project/.venv-source"
if [[ -e "$venv" || -L "$venv" ]]; then
    echo "Source environment already exists: $venv" >&2
    echo "Use a fresh checkout or move that environment before retrying." >&2
    exit 1
fi
echo "Development candidate only; setup uses pinned-version wheels from PyPI."
echo "This does not sign the app or establish redistribution or security clearance."
"$python" -m venv "$venv"
"$venv/bin/python" -m pip --isolated install --index-url https://pypi.org/simple --only-binary=:all: -r requirements.txt
"$venv/bin/python" -m pip check
env -u VAULTROTATE_SMOKE_LOG "$venv/bin/python" main.py --self-test
echo "Synthetic smoke test passed. To start interactive development testing:"
echo "  .venv-source/bin/python main.py"
echo "Use a disposable test account/vault; do not rely on this beta as your only credential store."
