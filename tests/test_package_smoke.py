"""Exercise the release smoke entry point in an isolated child process."""

import os
import re
import subprocess
import sys
from pathlib import Path

from vaultrotate.version import APP_VERSION


def test_version_is_safe_for_artifact_names():
    assert re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?", APP_VERSION)


def test_source_package_smoke(tmp_path):
    root = Path(__file__).resolve().parents[1]
    env = os.environ.copy()
    for name in ("HOME", "APPDATA", "LOCALAPPDATA", "XDG_DATA_HOME"):
        env[name] = str(tmp_path)
    result = subprocess.run(
        [sys.executable, str(root / "main.py"), "--self-test"],
        env=env,
        cwd=root,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    assert not list(tmp_path.rglob("vault.db"))
