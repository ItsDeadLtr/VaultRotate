#!/bin/bash
# Backward-compatible entry point for Apple Silicon source evaluation.
set -euo pipefail
project="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
if [[ "$(uname -s)" != Darwin || "$(uname -m)" != arm64 ]]; then
    echo "This helper is for Apple Silicon macOS; use scripts/setup_source.py elsewhere." >&2
    exit 1
fi
exec "${VAULTROTATE_PYTHON:-python3.12}" -I "$project/scripts/setup_source.py"
