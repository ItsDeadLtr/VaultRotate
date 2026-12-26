from pathlib import Path
from types import SimpleNamespace
import re
import subprocess
import sys

import pytest
from PySide6.QtWidgets import QLabel

import main
from scripts import setup_source
from vaultrotate.ui.vault_dialog import VaultDialog


def test_test_vault_uses_temporary_path_and_cleans_it(monkeypatch, tmp_path):
    normal = tmp_path / "normal.db"
    normal.write_bytes(b"sentinel")
    seen = []

    def fake_gui(path):
        assert path.name == "synthetic.db"
        assert path.parent.is_dir()
        assert path != normal
        path.write_bytes(b"synthetic")
        seen.append(path)
        return 0

    monkeypatch.setattr(main, "run_gui", fake_gui)
    monkeypatch.setattr(sys, "argv", ["main.py", "--test-vault"])
    assert main.main() == 0
    assert not seen[0].parent.exists()
    assert normal.read_bytes() == b"sentinel"


def test_normal_launch_preserves_default_vault(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["main.py"])
    monkeypatch.setattr(main, "run_gui", lambda: 123)
    assert main.main() == 123


def test_test_vault_cleans_up_after_failure(monkeypatch):
    seen = []
    def fail(path):
        path.touch()
        seen.append(path)
        raise RuntimeError("synthetic failure")
    monkeypatch.setattr(main, "run_gui", fail)
    monkeypatch.setattr(sys, "argv", ["main.py", "--test-vault"])
    with pytest.raises(RuntimeError):
        main.main()
    assert not seen[0].parent.exists()


def test_disposable_vault_dialog_warning(qtbot):
    dialog = VaultDialog(SimpleNamespace(is_initialized=False), test_mode=True)
    qtbot.addWidget(dialog)
    assert "DISPOSABLE TEST VAULT" in dialog.windowTitle()
    assert any("synthetic credentials" in label.text() for label in dialog.findChildren(QLabel))


@pytest.mark.parametrize("system,machine,expected", [
    ("Darwin", "arm64", True), ("Windows", "AMD64", True),
    ("Linux", "x86_64", True), ("Darwin", "x86_64", False),
    ("Windows", "ARM64", False), ("Linux", "aarch64", False),
])
def test_platform_support(system, machine, expected):
    assert setup_source.supported_target(system, machine) is expected


def test_source_lock_matches_requirements():
    project = Path(__file__).resolve().parents[1]
    requirements = [line.strip() for line in (project / "requirements.txt").read_text().splitlines()
                    if line.strip() and not line.startswith("#")]
    source_lock = (project / "requirements-source.lock").read_text()
    blocks = []
    for line in source_lock.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        line = line.removesuffix(" \\")
        if line.startswith(" "):
            assert blocks
            blocks[-1][1].append(line.strip())
        else:
            blocks.append((line.strip(), []))
    assert [pin for pin, _ in blocks] == requirements
    for _, hashes in blocks:
        assert hashes
        assert all(re.fullmatch(r"--hash=sha256:[a-f0-9]{64}", h) for h in hashes)



def test_source_setup_runs_only_hash_pinned_wheels_and_self_test(tmp_path, monkeypatch):
    (tmp_path / "requirements-source.lock").write_text("# synthetic\n")
    monkeypatch.setattr(setup_source.platform, "system", lambda: "Linux")
    monkeypatch.setattr(setup_source.platform, "machine", lambda: "x86_64")
    monkeypatch.setenv("VAULTROTATE_SMOKE_LOG", "/not-to-be-written")
    calls = []
    monkeypatch.setattr(subprocess, "run", lambda args, **kw: calls.append((args, kw)))
    setup_source.setup(tmp_path)
    assert len(calls) == 4
    install = calls[1][0]
    assert "--require-hashes" in install and "--only-binary=:all:" in install
    assert "https://pypi.org/simple" in install
    assert calls[-1][0][-1] == "--self-test"
    assert all("VAULTROTATE_SMOKE_LOG" not in kw["env"] for _, kw in calls)
    with pytest.raises(FileExistsError):
        setup_source.setup(tmp_path)
    assert len(calls) == 4


def test_source_setup_refuses_existing_directory(tmp_path, monkeypatch):
    (tmp_path / "requirements-source.lock").write_text("# synthetic\n")
    (tmp_path / ".venv-source").mkdir()
    monkeypatch.setattr(setup_source.platform, "system", lambda: "Linux")
    monkeypatch.setattr(setup_source.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(subprocess, "run", lambda *args, **kw: pytest.fail("unexpected subprocess"))
    with pytest.raises(FileExistsError):
        setup_source.setup(tmp_path)
