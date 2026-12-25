import unittest

from scripts.payload import check_runtime_source_pins


class RuntimeSourcePinsTests(unittest.TestCase):
    def test_matching_pins(self):
        audit = self.audit()
        check_runtime_source_pins(audit)

    def test_missing_python(self):
        audit = self.audit()
        audit["build"]["python"] = "3.12.10"
        with self.assertRaisesRegex(ValueError, "Python 3.12.10"):
            check_runtime_source_pins(audit)

    def test_missing_qt(self):
        audit = self.audit()
        audit["build"]["qt_build"] = "Qt 6.12.2 (shared)"
        with self.assertRaisesRegex(ValueError, "Qt/PySide 6.12.2"):
            check_runtime_source_pins(audit)

    @staticmethod
    def audit():
        return {
            "build": {"python": "3.12.16", "qt_build": "Qt 6.12.1 (shared)"},
            "sources": [
                {"filename": "Python-3.12.16.tar.xz"},
                {"filename": "qtbase-everywhere-src-6.12.1.tar.xz"},
                {"filename": "pyside-setup-everywhere-src-6.12.1.tar.xz"},
            ],
        }


if __name__ == "__main__":
    unittest.main()
