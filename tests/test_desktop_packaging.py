"""Verify native packaging options without requiring the build-only tools."""

import pytest

from scripts.build_desktop import platform_bundle_options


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
