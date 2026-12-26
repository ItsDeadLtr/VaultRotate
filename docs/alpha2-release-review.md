# VaultRotate 0.1.0-alpha.2 release review

**Hold distribution.** Local branch `alpha2-release-completion` targets main
`3a23e5fcc73c3846d0ad3609fc89ddc3101dc077`. Candidate code is
`da736afbc0276d30b0fbc2085215ec694a4112de`. This report follows the build.
Rebuild and repeat verification for a changed release commit or signature.

## Proposed PR and draft release notes

**Prepare native alpha.2 builds and verify runtime dependencies, notices and source inputs.**
VaultRotate by DeadLtr_ keeps the emerald interface, MIT license and
“made with ChatGPT for Skills Studio on Handshake” attribution. Updates Qt
Essentials and Shiboken to 6.12.1, uses the Windows system UCRT and a
Microsoft runtime prerequisite, and expands offline packaging tests.
Vault, login, rotation and storage behavior are unchanged. This alpha is
for evaluation with synthetic data only. See [installation, source staging
and library replacement](../BUILD.md) and [signing](../CODE_SIGNING.md).
Keep Actions restricted to audit and notice files. No tag or release approval.

## Candidate checklist, 2026-12-25

| Target | Evidence | Required before approval |
| --- | --- | --- |
| Apple Silicon | Private candidate, macOS 27.4 build 26D5036g, Python 3.12.16, PyInstaller 6.22.3. 307 entries, 112 exported notices, 872 collection records, no unresolved origins. | Clean supported Mac interactive run, minimum OS validation, legal and advisory review, Developer ID and notarization. |
| Windows 10/11 x64 | Baseline Windows Server 2025 only, 246 entries, 107 notices, 45 unresolved. New filtering has fixture coverage only. | Build privately on Windows, inspect new TOC and DLL origins, test clean OS and TLS, sign with approved trusted provider and verify Authenticode. |
| Ubuntu 24.04 x64 | Baseline only, 359 entries, 172 notices. Parsed 61 exact source pairs. | Build on Ubuntu, retrieve matching signed-index sources, validate all DSC members, review redistribution and test on clean desktop. |

Local files are excluded from Git. The archive, checksum, audit and review
folder share the prefix `artifacts/VaultRotate-0.1.0-alpha.2-macos-arm64-da736afbc027-candidate`.
SHA-256 values below distinguish old evidence from this candidate.

| Object | SHA-256 |
| --- | --- |
| macOS .tar.gz | `d1e9dc89642f887703179b96f7b6d27cc2869b04e72906e0e6abc20eb7ce06ae` |
| macOS executable | `678f5f0db26d024971db5c17046555e3df29bee6af52b0273c94e4e5aadc6019` |
| macOS -audit.json | `f71c5ff5d71ee01a29a27badf2e6ccb462d7eb22c8aa7cd18fd0dc3b900dc8c8` |
| macOS -review/notice-manifest.json | `53b0a9b3f180a015fb70698c0c5132bf356457dc7ecf2300b77027395f7812c1` |
| [Source pins](../third_party/upstream/sources.json) | `2f80320d1f5c91350edf548771a36d1a94fbbc9f91c7cce855e690b462fae57c` |
| Windows baseline zip, kit-reported | `57d274d25fe6edaba569037fecbf80a20ed0f1688e6bf69509b0d4c82b0412a9` |
| Linux baseline tar.gz, kit-reported | `7023e3f051f21757b4dd652f907959569edb51ee3ddf4b81e527aac777401914` |
| Mac baseline tar.gz, kit-reported | `89dc25596cd6e5e0f8b24907efcd0cd27b78d410a138198ab32ad7f4f6cf2099` |

The kit verifier passed all 373 baseline notices. Local
`artifacts/platform-inventories.json` contains all four audits including native
input hashes, bundle paths, component owners and notices. No baseline binaries
were available for independent verification. Ignore `artifacts/superseded`.

The new Mac archive passed the verifier with the separate source directory
`../VaultRotate-alpha2-private-sources-da736af`. Smoke passed before archiving
and after extraction. It exercised Qt UI rendering, synthetic vault creation,
save, lock, unlock, reopen, local analysis, native rotation lock, encrypted
backup, verification, restore to a fresh file, private CSV export and offline
TLS initialization. On each clean target repeat these interactively, check
restored account contents and exported data, test a controlled TLS connection,
and record OS, commit, final archive hash and outcome. No live service or real
account was tested. Earlier manual Mac results apply only to the earlier build.

### Library replacement experiment

In a separate extracted copy, used `lipo -thin arm64` on the 6.12.1 wheel's
QtCore, set its install ID with `install_name_tool -id @rpath/QtCore`, and
replaced Contents/Frameworks/PySide6/Qt/lib/QtCore.framework/Versions/A/QtCore.
Ran `codesign --force --sign -` on Versions/A then the app, verified with
`codesign --verify --deep --strict`, and reran the executable with `--self-test`.
QtCore changed from `ee6c492b184720caa783a2fae3a7330b6f0aa7080a3d012ee8104ba9be8e7180`
to `c07502b7ce97443ec539d373ff556938dd9befc60c246a39d672d9301608450e`.
Both runs passed. This tests same-version replacement locally. Retest modified
source builds and any hardened runtime policy. No valid signing identity was
found. Confirm owner access to [Developer ID and notarization](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution)
and Windows signing through a secure provider, keeping credentials outside Git.

## Source and licensing decisions still required

* 172 SHA-256 checked review archives include Qt and PySide source, Python,
  PyPI sdists, OpenSSL, system library sources, the pywin32 b311 GitHub tag
  and 131 crates from two Cargo locks. The b311 digest is locally recorded.
  The separate build-evidence directory contains installed Homebrew recipes,
  a Homebrew sysconfig patch from HEAD and comparison wheels. Confirm patch
  provenance against the original bottle. Keep these private pending review.
* The Mac Qt build reports shared arm64 Apple LLVM 17.0.0. All 35 native
  Qt/PySide/Shiboken inputs matched wheel members by SHA-256, recorded in
  `artifacts/wheel-comparison.json`. Core, DBus, Gui, Network and Widgets
  map to qtbase, Svg to qtsvg, extra image plugins to qtimageformats and
  bindings to pyside-setup. Check the exact build flags, patches, plugin and
  static library selection including ICU, graphics and Mesa where applicable.
  The wheels still lack full license files. Review the upstream extracts
  against each build and [Qt LGPL requirements](https://www.qt.io/development/open-source-lgpl-obligations).
  Remove unnecessary GPL-only components or request an explicit licensing decision.
* Homebrew Python 3.12.16 links OpenSSL 3.5.9. Cryptography 50.0.2 reports
  4.0.3. OpenSSL license, author and copyright material is included. Homebrew
  xz 5.8.4, SQLite 3.54.1 and mpdecimal 4.0.1 match local recipes. Python
  runtime and wheel notices include cryptography, Argon2, CFFI, pydantic_core
  and PyInstaller. Check actual linked Rust features, libffi, bootloader
  exception and embedded dependencies against producer build records.
* Windows baseline VC runtime inputs came from PySide6 Essentials (5),
  Shiboken (3) and CPython (2). No app-local redistribution entitlement
  presumed. See [Microsoft UCRT deployment](https://learn.microsoft.com/en-us/cpp/windows/universal-crt-deployment).
  Baseline libssl-3.dll and libcrypto-3.dll came from Python 3.12.10. The
  extra -x64 pair remains unidentified. Restricted build PATH and a supplier
  check reject that pair. Verify Schannel, Python HTTPS and actual loaded DLLs
  on Windows before accepting the change. The b311 LGPL text was located in
  adodbapi, absent from the baseline collection. Confirm individual win32
  source exceptions and final modules separately.
* [Qt advisories](https://www.qt.io/security-advisories) list 6.12.1 for
  CVE-2026-105924 and CVE-2026-131915. QtGui font issue CVE-2026-124650
  includes 6.12.1. Require a reviewed patch or fixed wheel and fresh tests.
  Recheck [Qt patches](https://download.qt.io/official_releases/qt/6.12/),
  [OpenSSL advisories](https://openssl-library.org/news/vulnerabilities-3.5/)
  and platform backports immediately before approval. No blanket clearance.
* Obtain qualified review of exact corresponding sources, required notices,
  modification rights and distribution terms. Provide durable versioned
  source downloads alongside each binary with matching links in its notices.
  A local cache alone cannot fulfill this. Obtain owner approval of the
  final signed hashes and evidence before any publication.

If self-contained distribution remains blocked, a separate native launcher
could require Python 3.12 and internet access, fetch hash-pinned provider
wheels into an isolated environment, and ship only project code. This needs
a separate owner decision and platform testing. Architecture remains unchanged.

## Regression record

Python 3.12.16, offscreen Qt, full pytest suite on this Mac. Project venv
with Qt 6.12.0 passed 5,313 tests in 74.52 seconds. Clean build venv with
Qt 6.12.1 passed 5,313 tests in 71.35 seconds. Local logs are under
`artifacts/`. The metadata-only workflow, supply-chain pins and main were
left unchanged. No public PR, push, merge, tag or release was performed.

## Follow-up source-evaluation checkpoint (2026-12-25)

The owner reported **62/62 Ubuntu source packages verified** after recovering
historical versions. The three supplied external candidate audits for
`bc1feb7beac027dac6e685c7eac5cd1e5edfbacf` identify Qt 6.12.1 and passed
frozen smoke tests; the Linux audit contains 62 exact source/version pairs.
The owner also previously reported successful upstream archive verification.
These reports refer to historical artifacts. The actual external archives and
source cache are not in this checkout, so corresponding source, hashes of the
actual archives, and redistribution approval are not independently established
here.

The source evaluation option now has a cross-platform setup, hash-pinned
PyPI wheels and a disposable test vault. The existing self-contained packaging
workflow remains metadata-only for public Actions. No executable release
has been approved; this is not a production-ready universal password rotator.
The current UI contains explicit in-development pages and no real
website-specific automation adapter. Do not imply otherwise in release notes.

The security issue remaining in the pinned GUI framework is
[CVE-2026-124650](https://www.qt.io/blog/security-advisory-cve-2026-124650-qt),
an availability issue in font loading. Do not load untrusted fonts. A fixed
Qt release or reviewed upstream patch, native clean-machine testing, actual
corresponding-source and notices review, and trusted signing decisions remain
necessary for public frozen binaries. Do not change the candidate's version
or publish it as stable solely because the source evaluation path works.
