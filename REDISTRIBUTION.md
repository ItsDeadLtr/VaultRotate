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

## Alpha 1 findings and alpha 2 audit

All three alpha 1 candidate audits at commit 72bda66deea9 reported passed smoke tests. The Linux bundle also carried unused GNU Readline, licensed under GPLv3; exclude its Python extension before freezing and reject any remaining Readline library. Qt's LGPL and other notice/source obligations remain open. The Windows bundle contains Microsoft runtime binaries whose redistribution permissions must be confirmed.

Alpha 2 adds provenance from PyInstaller's collection and embedded Python-module records, maps installed distribution ownership and Debian/Ubuntu source-package versions where resolvable, and copies available native copyright notices. The collection paths are logical PyInstaller names, not necessarily identical to final macOS bundle paths. Unresolved entries, embedded third-party code, Windows runtime rights, and exact corresponding source still require review. This is not a license approval gate or a complete SBOM.

## Candidate audit

1. Run the Package desktop candidates workflow on main with binary upload
   disabled, using a fresh build environment.
2. Retrieve each metadata-only `vaultrotate-audit-…` artifact. It includes
   the commit, target, actual file paths, file hashes or symlink targets, and
   installed wheel license metadata plus collection provenance. It does **not** contain executable files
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

- GNU Readline: https://tiswww.case.edu/php/chet/readline/rltop.html
- Microsoft runtime: https://learn.microsoft.com/en-us/cpp/windows/redistributing-visual-cpp-files

## Release-review evidence update

The previous alpha 2 audits at commit 8e4dd7af12dc reported passing smoke tests
on all three targets. Linux resolved 80 binary packages to 61 distinct
source/version pairs. Windows had 45 unresolved collection records (API-set
DLLs, UCRT and two OpenSSL DLLs); file location, version-resource metadata
and original binary SHA-256 now provide additional evidence rather than
assuming that a filename grants redistribution permission.

The workflow now uploads **only** audits and a text-only notice review
artifact. There is no public candidate-upload checkbox while review is
pending. Local builds still produce the executable archive, checksum and
external audit for controlled testing and verification. A later release
process must explicitly review the exact archives it distributes.

New evidence:

- Each collected native binary/extension records its original SHA-256 and size.
  Windows also records a coarse source directory category and numeric file
  and product versions when present. Those fields are not a signature,
  proof of supplier identity, or license grant; unresolved origins remain
  unresolved until confirmed. Python and cryptography OpenSSL versions are
  separately reported and do not identify every OpenSSL DLL by themselves.
- Wheel notice collection recognizes conventional notice files outside the
  distribution metadata directory. Available Python runtime license files
  and standard GPLv3/LGPLv3 texts are included. Missing upstream notices,
  copyright statements and third-party component texts must still be obtained.
- The notice-only review artifact includes hashes for exported plain UTF-8
  texts and explicit skipped-file entries; any omitted text or non-UTF-8
  notice needs separate review. It does not include application executables.
- Linux exact source package/version pairs appear in `linux-sources.json`.
  Use these versions to retrieve corresponding source from official package
  archives. For example, on the matching Ubuntu release with source package
  repositories configured, `apt-get source --download-only PACKAGE=VERSION`.
  Archive and verify the exact upstream sources, distribution patches and
  required build information, not merely this list. Older versions may
  require official archive retrieval.
- The external audit records the resulting candidate archive name, size and
  SHA-256. The embedded audit omits this circular self-reference.

Before distribution, verify the exact Qt/PySide6/Shiboken source and license
coverage, including embedded components and applicable replacement/relinking
rights. Review actual Microsoft redistributable terms for the precise runtime
files and supported OS, rather than treating an OS directory or a version
resource as permission. Review native Linux and Python dependency terms
including static dependencies. Collect the necessary corresponding source
and notices, test supported clean machines, and assess signatures and
notarization. No audit or integrity check here grants release approval.
