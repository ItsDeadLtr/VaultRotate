# Desktop candidate redistribution review

**Status: pending.** This document is a technical compliance checklist, not
legal clearance. Keep public binary uploads disabled until every target is
reviewed. VaultRotate's own code remains MIT-licensed.

## Findings and scope

The initial Linux frozen build included Qt Virtual Keyboard, Qt PDF and
associated native libraries despite the app using only Qt Core, Gui and Widgets.
Qt Virtual Keyboard has a GPLv3 or commercial licensing model. Qt PDF is
separately licensed and includes PDFium third-party components. Neither feature
is used in VaultRotate. Use the pinned PySide6 Essentials wheel, rather than
the full PySide6 metapackage, and reject known unwanted Qt components in the
assembled candidate. This reduces scope; it does not establish compliance.

The previous wheel notice inventory did not contain license files for the
Qt/PySide/Shiboken wheels. Installed distribution metadata is not a substitute
for full license texts, copyright notices or corresponding source.

| Component | Review action |
| --- | --- |
| VaultRotate | Include MIT license and copyright. |
| Qt / PySide6 / Shiboken | Identify exact bundled modules and embedded third-party components; confirm license choices; provide required notices, GPL/LGPL texts, exact corresponding source access, and permit library replacement and applicable reverse engineering. |
| Python runtime and extensions | Include applicable PSF and third-party notices for bundled runtime, standard library and native extensions. |
| Cryptography / Argon2 / CFFI / Pydantic / zxcvbn | Confirm pinned wheel licenses and bundled transitive native code, including OpenSSL and Argon2; include required notices and source where applicable. |
| OS-specific native libraries | Map every bundled DLL, dylib, framework and shared object to its package, version, license, notices and source obligations. Linux libraries copied from the runner are not covered solely by Python wheel metadata. |
| PyInstaller | Review bootloader exception and dependency terms; the exception does not waive other licenses. Distinguish build-only tooling from redistributed code. |

## Candidate audit

1. Run the Package desktop candidates workflow on main with binary upload
   disabled, using a fresh build environment.
2. Retrieve each metadata-only `vaultrotate-audit-…` artifact. It includes
   the commit, target, actual file paths, file hashes or symlink targets, and
   installed wheel license metadata. It does **not** contain executable files
   or user vault data. The inventory is not a complete SBOM; it does not
   enumerate every component statically embedded in a binary or the PyInstaller
   Python archive.
3. Identify licenses and source origins of the exact files for each target,
   including embedded code. Gather authoritative license texts and notices.
4. Prepare a distribution notice and exact corresponding source availability
   for components requiring it; verify license-required replacement and
   modification rights, including on macOS. Review all third-party terms.
5. Only approve uploading or publishing binaries after resolving the outstanding
   obligations. Test packaged apps with synthetic data; unsigned candidates
   are not signed installers.

## Primary references

- Qt licensing: https://doc.qt.io/qt-6/licensing.html
- Qt open-source obligations: https://www.qt.io/development/open-source-lgpl-obligations
- Qt Virtual Keyboard: https://doc.qt.io/qt-6/qtvirtualkeyboard-index.html
- Qt PDF licensing: https://doc.qt.io/qt-6/qtpdf-licensing.html
- Qt for Python: https://doc.qt.io/qtforpython-6/
- PyInstaller license: https://pyinstaller.org/en/stable/license.html
- LGPLv3: https://www.gnu.org/licenses/lgpl-3.0.html
- Python license: https://docs.python.org/3/license.html
