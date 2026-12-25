import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from scripts.collect_ubuntu_sources import check_source, collect, load_manifest


class SourceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def make_dsc(
        self,
        name="example",
        version="1:2.0-1ubuntu1",
        filename="example_2.0.orig.tar.xz",
    ):
        data = b"fixture source archive"
        sha = hashlib.sha256(data).hexdigest()
        (self.root / "test.dsc").write_text(
            f"Format: 3.0 (quilt)\nSource: {name}\nVersion: {version}\nChecksums-Sha256:\n {sha} {len(data)} {filename}\n",
            encoding="utf-8",
        )
        if "/" not in filename:
            (self.root / filename).write_bytes(data)
        return filename

    def test_exact_source_hashes(self):
        self.make_dsc()
        self.assertEqual(len(check_source(self.root, "example", "1:2.0-1ubuntu1")), 2)

    def test_mismatched_version(self):
        self.make_dsc()
        with self.assertRaisesRegex(ValueError, "version mismatch"):
            check_source(self.root, "example", "1:2.0-1ubuntu2")

    def test_tampered_source(self):
        path = self.make_dsc()
        (self.root / path).write_bytes(b"tampered source")
        with self.assertRaisesRegex(ValueError, "invalid source member"):
            check_source(self.root, "example", "1:2.0-1ubuntu1")

    def test_escaping_source_path(self):
        self.make_dsc(filename="../outside.tar.xz")
        with self.assertRaisesRegex(ValueError, "Unsafe"):
            check_source(self.root, "example", "1:2.0-1ubuntu1")

    def test_bad_package_rejected(self):
        p = self.root / "manifest.json"
        p.write_text(json.dumps([{"source_package": "--bad", "source_version": "1.0"}]))
        with self.assertRaisesRegex(ValueError, "Invalid source package"):
            load_manifest(p)

    def test_missing_package_is_incomplete(self):
        result = collect([("example", "1.0")], self.root / "out", download=False)
        self.assertEqual(result[0]["status"], "incomplete")


if __name__ == "__main__":
    unittest.main()
