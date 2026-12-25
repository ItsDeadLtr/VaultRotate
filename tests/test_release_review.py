"""Dependency-free tests for the release review and integrity helpers."""
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from scripts import release_review
from scripts.verify_candidate import verify_candidate


class ReleaseReviewTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def test_notice_paths_include_wheel_nested_licenses_not_native_code(self):
        for name in ("PySide6/LICENSE.LGPL3", "pkg.dist-info/licenses/COPYING",
                     "pkg/Qt/LICENSES/MIT.txt", "pkg/COPYRIGHT"):
            self.assertTrue(release_review.is_notice_path(Path(name)), name)
        for name in ("pkg/license.py", "pkg/LICENSES/native.dll", "pkg/normal.dat"):
            self.assertFalse(release_review.is_notice_path(Path(name)), name)

    def test_notice_export_is_text_only_and_hashes_exact_bytes(self):
        notices = self.root / "notices"
        notices.mkdir()
        text = b"License text\r\n"
        (notices / "LICENSE").write_bytes(text)
        (notices / "binary").write_bytes(b"MZ\x00\x01")
        (notices / "non-utf8").write_bytes(b"\xff")
        (notices / "large").write_bytes(b"x" * (4 * 1024 * 1024 + 1))
        review = self.root / "review"
        manifest = release_review.export_notice_review(notices, review)
        self.assertEqual(manifest["exported"], [{
            "path": "LICENSE", "size": len(text), "sha256": hashlib.sha256(text).hexdigest()
        }])
        self.assertEqual((review / "notices/LICENSE").read_bytes(), text)
        self.assertEqual({r["path"] for r in manifest["skipped"]}, {"binary", "non-utf8", "large"})
        self.assertEqual(json.loads((review / "notice-manifest.json").read_text()), manifest)
        self.assertNotIn(str(self.root), repr(manifest))

    def test_windows_location_no_absolute_path(self):
        windows = self.root / "Windows"
        system = windows / "System32"
        python = self.root / "Python"
        for path, expected in (
            (system / "ucrtbase.dll", "windows-system-directory"),
            (windows / "WinSxS" / "test.dll", "windows-component-store"),
            (python / "DLLs" / "libcrypto.dll", "python-installation"),
            (windows / "other.dll", "other-windows-directory"),
            (self.root / "elsewhere" / "test.dll", "other-build-location"),
        ):
            self.assertEqual(release_review.windows_location(path, windows, system, python), expected)

    def test_native_evidence_hash_and_windows_version(self):
        windows = self.root / "Windows"
        system = windows / "System32"
        system.mkdir(parents=True)
        native = system / "test.dll"
        native.write_bytes(b"test native file")
        api = SimpleNamespace(
            GetWindowsDirectory=lambda: str(windows),
            GetSystemDirectory=lambda: str(system),
            GetFileVersionInfo=lambda path, subblock: {
                "FileVersionMS": (10 << 16), "FileVersionLS": (26100 << 16) | 7,
                "ProductVersionMS": (10 << 16), "ProductVersionLS": (26100 << 16) | 8,
            },
        )
        with patch.dict(sys.modules, {"win32api": api, "pywintypes": SimpleNamespace(error=OSError)}):
            with patch.object(sys, "platform", "win32"):
                evidence = release_review.native_evidence(native, "windows-x64")
        self.assertEqual(evidence["location"], "windows-system-directory")
        self.assertEqual(evidence["source_sha256"], hashlib.sha256(native.read_bytes()).hexdigest())
        self.assertEqual(evidence["file_version"], "10.0.26100.7")
        self.assertEqual(evidence["product_version"], "10.0.26100.8")
        self.assertNotIn(str(self.root), repr(evidence))

    def test_windows_version_missing_is_not_fabricated(self):
        def missing(*args):
            raise OSError("No resource")
        with patch.dict(sys.modules, {"win32api": SimpleNamespace(GetFileVersionInfo=missing),
                                      "pywintypes": SimpleNamespace(error=OSError)}):
            self.assertEqual(release_review.windows_version(self.root / "test.dll"), {})

    def test_python_notices_deduplicate(self):
        (self.root / "LICENSE.txt").write_text("Synthetic notice", encoding="utf-8")
        destination = self.root / "out"
        with patch.object(sys, "base_prefix", str(self.root)), patch.object(
            release_review.sysconfig, "get_path", return_value=str(self.root)
        ):
            self.assertEqual(release_review.copy_python_notices(destination), ["000-LICENSE.txt"])
        self.assertEqual((destination / "000-LICENSE.txt").read_text(), "Synthetic notice")

    def test_linux_source_manifest_preserves_exact_versions_and_deduplicates(self):
        def entry(binary, version):
            return {"origin": {"kind": "deb", "package": binary,
                               "source_package": "example", "source_version": version}}
        manifest = release_review.linux_source_manifest([
            entry("libexample1:amd64", "1:2.0-1ubuntu1"),
            entry("libexample2:amd64", "1:2.0-1ubuntu1"),
            entry("libexample1:amd64", "1:2.0-1ubuntu1"),
            entry("libexample1:amd64", "1:2.0-1ubuntu2"),
            {"origin": {"kind": "unresolved"}},
        ])
        self.assertEqual(manifest, [
            {"source_package": "example", "source_version": "1:2.0-1ubuntu1",
             "binary_packages": ["libexample1:amd64", "libexample2:amd64"]},
            {"source_package": "example", "source_version": "1:2.0-1ubuntu2",
             "binary_packages": ["libexample1:amd64"]},
        ])

    def make_candidate(self):
        archive = self.root / "candidate.zip"
        archive.write_bytes(b"exact archive")
        digest = release_review.sha256(archive)
        audit = self.root / "audit.json"
        checksum = self.root / "checksum.sha256"
        data = {"build": {"smoke_test": "passed", "target": "windows-x64", "source_commit": "a" * 40},
                "candidate_archive": {"filename": archive.name, "size": archive.stat().st_size,
                                      "sha256": digest}}
        release_review.write_json(audit, data)
        checksum.write_text(f"{digest}  {archive.name}\n", encoding="utf-8")
        return archive, audit, checksum

    def test_verify_candidate_rejects_opaque_bytes_even_with_valid_checksum(self):
        with self.assertRaises((KeyError, ValueError)):
            verify_candidate(*self.make_candidate())

    def test_verify_candidate_rejects_same_size_tampering(self):
        archive, audit, checksum = self.make_candidate()
        archive.write_bytes(b"EXACT archive")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            verify_candidate(archive, audit, checksum)

    def test_verify_candidate_rejects_wrong_checksum(self):
        archive, audit, checksum = self.make_candidate()
        checksum.write_text("0" * 64 + "  candidate.zip\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Checksum file"):
            verify_candidate(archive, audit, checksum)

    def test_verify_candidate_rejects_unpassed_smoke(self):
        archive, audit, checksum = self.make_candidate()
        data = json.loads(audit.read_text())
        data["build"]["smoke_test"] = "failed"
        release_review.write_json(audit, data)
        with self.assertRaisesRegex(ValueError, "smoke"):
            verify_candidate(archive, audit, checksum)

    def test_workflow_has_no_binary_upload_path(self):
        workflow = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "package.yml"
        text = workflow.read_text(encoding="utf-8")
        self.assertNotIn("upload_candidates", text)
        for extension in ("*.zip", "*.tar.gz", "*.sha256"):
            self.assertNotIn(extension, text)
        self.assertIn("artifacts/VaultRotate-*-review/", text)


if __name__ == "__main__":
    unittest.main()
