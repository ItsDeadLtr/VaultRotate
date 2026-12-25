"""Verify native packaging options without requiring the build-only tools."""

import hashlib

import pytest

from scripts.build_desktop import inspect_bundle, platform_bundle_options


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("windows-x64", ["--hidden-import", "win32timezone"]),
        ("macos-arm64", ["--osx-bundle-identifier", "com.deadltr.vaultrotate"]),
        ("macos-x64", ["--osx-bundle-identifier", "com.deadltr.vaultrotate"]),
        ("linux-x64", []),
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
