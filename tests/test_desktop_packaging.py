"""Verify native packaging options without requiring the build-only tools."""

import hashlib

import pytest

from scripts.build_desktop import ROOT, inspect_bundle, platform_bundle_options, platform_icon


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("windows-x64", ["--hidden-import", "win32timezone"]),
        ("macos-arm64", ["--osx-bundle-identifier", "com.deadltr.vaultrotate", "--exclude-module", "readline"]),
        ("macos-x64", ["--osx-bundle-identifier", "com.deadltr.vaultrotate", "--exclude-module", "readline"]),
        ("linux-x64", ["--exclude-module", "readline"]),
    ],
)
def test_native_bundle_options(target, expected):
    assert platform_bundle_options(target) == expected

def test_bundle_inventory_records_relative_paths_and_hashes(tmp_path):
    binary = tmp_path / "app.dll"
    binary.write_bytes(b"test")
    assert inspect_bundle(tmp_path) == [
        {"path": "app.dll", "size": 4, "sha256": hashlib.sha256(b"test").hexdigest()}
    ]


@pytest.mark.parametrize("filename", [
    "libQt6VirtualKeyboard.so.6", "qtvirtualkeyboardplugin.dll",
    "QtVirtualKeyboard.framework", "Qt6Pdf.dll", "qpdf.dll",
    "QtWebEngineCore.framework", "libQt6WebEngineCore.so.6",
])
def test_bundle_rejects_unused_qt_components(tmp_path, filename):
    component = tmp_path / "Qt" / filename
    component.parent.mkdir()
    component.touch()
    with pytest.raises(RuntimeError, match="Unexpected unused Qt component"):
        inspect_bundle(tmp_path)

@pytest.mark.parametrize("target,extension,signature", [
    ("windows-x64", ".ico", b"\x00\x00\x01\x00"),
    ("macos-arm64", ".icns", b"icns"),
    ("macos-x64", ".icns", b"icns"),
])
def test_native_icons_are_preconverted(target, extension, signature):
    logo = ROOT / "vaultrotate" / "assets" / "vaultrotate.png"
    icon = platform_icon(logo, target)
    assert icon == logo.with_suffix(extension)
    assert icon.read_bytes().startswith(signature)


def test_linux_does_not_require_icon_conversion():
    assert platform_icon(None, "linux-x64") is None


def test_pillow_not_required_by_build():
    requirements = (ROOT / "requirements-build.txt").read_text(encoding="utf-8")
    assert "pillow" not in requirements.casefold()

@pytest.mark.parametrize("name", ["libreadline.so.8", "readline.cpython-312-x86_64-linux-gnu.so"])
def test_bundle_rejects_readline(tmp_path, name):
    (tmp_path / name).touch()
    with pytest.raises(RuntimeError, match="GNU Readline"):
        inspect_bundle(tmp_path)
