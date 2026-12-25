"""Exercise the release smoke entry point in an isolated child process."""

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from vaultrotate.version import APP_VERSION


def test_version_is_safe_for_artifact_names():
    assert re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?", APP_VERSION)


@pytest.mark.parametrize("file_diagnostics", [False, True])
def test_source_package_smoke(tmp_path, file_diagnostics):
    root = Path(__file__).resolve().parents[1]
    env = os.environ.copy()
    for name in ("HOME", "APPDATA", "LOCALAPPDATA", "XDG_DATA_HOME"):
        env[name] = str(tmp_path)
    log = tmp_path / "smoke.log"
    env.pop("VAULTROTATE_SMOKE_LOG", None)
    if file_diagnostics:
        env["VAULTROTATE_SMOKE_LOG"] = str(log)
    result = subprocess.run(
        [sys.executable, str(root / "main.py"), "--self-test"],
        env=env,
        cwd=root,
        capture_output=True,
        text=True,
        timeout=120,
    )
    diagnostics = log.read_text(encoding="utf-8") if log.exists() else result.stdout + result.stderr
    if file_diagnostics:
        assert log.is_file(), diagnostics
    assert result.returncode == 0, diagnostics
    assert "[smoke] Checking native rotation lock" in diagnostics
    assert "[smoke] All smoke checks passed" in diagnostics
    assert not list(tmp_path.rglob("vault.db"))


def test_windowed_smoke_failure_is_logged(tmp_path, monkeypatch):
    import main
    from vaultrotate.ui import package_smoke

    def fail():
        raise RuntimeError("Synthetic diagnostic failure")

    log = tmp_path / "smoke.log"
    monkeypatch.setenv("VAULTROTATE_SMOKE_LOG", str(log))
    monkeypatch.setattr(package_smoke, "run_smoke_test", fail)
    # Match the Windows windowed bootloader's missing output streams.
    with monkeypatch.context() as context:
        context.setattr(sys, "stdout", None)
        context.setattr(sys, "stderr", None)
        result = main._self_test()
    assert result == 1
    diagnostics = log.read_text(encoding="utf-8")
    assert "Traceback" in diagnostics
    assert "RuntimeError: Synthetic diagnostic failure" in diagnostics
