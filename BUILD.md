# Development and build

From the repository root, create a Python 3.12 virtual environment:

```sh
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest tests/ -q
python main.py
```

On Windows use `py -3.12 -m venv .venv` and `.venv\Scripts\Activate.ps1` in PowerShell. Run the same pip, pytest and application commands. Windows rotation locking uses the pinned Windows-only pywin32 dependency and requires a local fixed NTFS volume. Existing lock files with unsafe ownership, permissions, links or reparse points are rejected rather than silently repaired. Backup and CSV export destinations on Windows must also be on local fixed NTFS volumes so temporary output files can receive a private ACL before writing. CSV exports contain plaintext passwords and must be handled securely.

The pinned dependencies must resolve on the target platform. Installer builds and signing are not yet verified. The following portable candidate recipe is the first packaging stage.

## Desktop build candidates

The initial public pre-release uses native, portable PyInstaller bundles.
Build each target on its own operating system with Python 3.12 (not by
cross-compiling). Commit the source changes first. In a fresh build venv:

```sh
python -m pip install -r requirements.txt -r requirements-build.txt
python -m pip check
python main.py --self-test
python scripts/build_desktop.py
```

The script builds an onedir application, runs the frozen executable against
a temporary synthetic vault (including encrypted backup and OS locking), and
creates an archive plus SHA-256 checksum in `artifacts/`. The archive includes
the commit ID, build environment, dependency inventory and wheel-provided
license notices. This is traceability metadata, not a signed attestation,
complete SBOM or guarantee of bit-for-bit reproducibility. The unpacked
build is in `dist/desktop/`.

- Windows x64: ZIP containing the portable application directory. Keep its
  supporting files alongside `VaultRotate.exe`; use a local fixed NTFS volume.
- Apple Silicon macOS: tar.gz containing the native `VaultRotate.app` bundle.
  This is not a universal binary, notarized app or DMG.
- Linux x64: tar.gz containing a native executable and its supporting files.
  Keep these together; Linux compatibility depends on system libraries.
  The CI build baseline is Ubuntu 24.04, not every Linux distribution.

After merging the recipe, the repository owner can run **Package desktop
candidates** manually from `main` in GitHub Actions. The workflow uses pinned
Actions with read-only repository access and builds and smoke-tests candidates.
It uploads only the audit and notice-review evidence, not executable archives:
artifacts of a public repository may be accessible publicly. Each successful
local candidate archive contains `build-info.json` and has a sibling checksum.
Do not publish these as official
installers until interactive target-platform testing, dependency-license
review, release checks and applicable signing/notarization are complete.

For dependency-license review, the copied notices and inventory enumerate the
installed build environment, not just bundled modules. Review the actual
frozen files and all applicable redistribution requirements, including the Qt
libraries and their third-party components, before distributing releases.

Do not bypass operating-system code-signing or Gatekeeper warnings.

See [REDISTRIBUTION.md](REDISTRIBUTION.md) for outstanding license obligations.
Candidate builds produce a metadata-only audit (relative file paths, hashes,
symlink targets, installed wheel metadata), uploaded separately by the workflow
even when executable archive upload is disabled. Review all three audits before
approving binary distribution. A passed smoke test is not license clearance.


### Verify a local candidate before any release

Use the external audit (not the copy embedded inside the archive), checksum
and exact local archive produced by the same build:

```sh
python scripts/verify_candidate.py PATH_TO_ARCHIVE PATH_TO_AUDIT_JSON PATH_TO_SHA256 --sources PRIVATE_SOURCE_DIRECTORY
```

This verifies the archive bytes against the audit and checksum. It does not
authenticate the publisher, prove license clearance, or substitute for
platform signing. The workflow also exports a review-only license text
manifest, available Python runtime notices and an exact Linux source package
list. See REDISTRIBUTION.md for the remaining release gates.

### Private staging and library replacement

Use Python 3.12 in a fresh environment with both requirements files. Run
`python -m scripts.fetch_sources PRIVATE_SOURCE_DIRECTORY` outside the
distribution workflow, from the repository root. This checks the upstream
review set. On Ubuntu 24.04 x64 enable matching official deb-src entries
with the Ubuntu archive keyring and refresh signed indexes. In a new private
directory run `python scripts/collect_ubuntu_sources.py FINAL_AUDIT PRIVATE_SOURCE_DIRECTORY/ubuntu --download`.
Keep signed index evidence and build recipes. Investigate any missing exact
version through Ubuntu or Launchpad before proceeding. Never substitute a
different version or trust an unauthenticated DSC. Run the verifier above.
Stage only cleared corresponding sources, including patches and build scripts,
next to the matching binary with durable access and explicit URLs in its notices.

For a private test, copy the complete extracted candidate. Locate dynamic
libraries using bundle_files in bundle-audit.json. On Windows or Linux replace
the matching files below VaultRotate/_internal, preserving plugin directories
and symlinks. On macOS use VaultRotate.app/Contents/Frameworks, preserving
install names, architecture, framework links and compatible Python/Qt ABI.
Use compatible builds from the reviewed sources. Changes invalidate the
original signature and checksum. For a locally built test copy sign modified
Mach-O objects and enclosing frameworks inside out, then sign the app with
`codesign --force --sign - VaultRotate.app`. Verify with
`codesign --verify --deep --strict VaultRotate.app`. This is local ad-hoc
signing only. Never disable OS protections. Run the copied executable with
`--self-test` and repeat interactive checks with synthetic data.

Keep the sibling `-review` folder alongside the archive. Verification also
compares the external notice files and both review manifests, and requires
the source pins from the matching checkout. Keep local test copies separate.

For Windows 10/11 x64 install the current [Microsoft Visual C++ v14 x64
Redistributable](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist)
directly from Microsoft. Check the publisher before running the installer.
Use Windows Update for system runtime servicing. Extract the full zip to a
user-owned folder and launch VaultRotate/VaultRotate.exe. For Ubuntu 24.04
x64 extract the tarball preserving permissions and links, then launch
VaultRotate/VaultRotate. On Apple Silicon use the complete VaultRotate.app
from the extracted tarball. These instructions are for approved test builds.
Keep notices and documentation with the application.


### No-cost source evaluation (Apple Silicon, Windows x64, Linux x64)

Use a fresh source checkout or source archive. Install a trusted native Python
3.12.16 or newer 3.12 security release where available. The evaluation helper
accepts Python 3.12.10 or later in the 3.12 series, and warns if the runtime is
older than 3.12.16. This is not approval to distribute or use an old runtime
for production passwords.

On Ubuntu 24.04 x64, install the Qt runtime prerequisites from signed Ubuntu
repositories if necessary:

```sh
sudo apt-get update
sudo apt-get install -y libegl1 libgl1 libxkbcommon0 libdbus-1-3 libxcb-cursor0 libxcb-icccm4 libxcb-image0 libxcb-keysyms1 libxcb-render-util0 libxcb-xinerama0 libxcb-xkb1 libxkbcommon-x11-0
```

On Windows use the current Microsoft Visual C++ v14 x64 Redistributable
directly from Microsoft if needed. Follow the vendor's installation and
publisher verification instructions. The helper does not install system
packages, request administrator privileges, or bypass OS protections.

From the project directory, run `python3.12 scripts/setup_source.py` on macOS
or Linux; on Windows run `py -3.12 scripts/setup_source.py`. The Apple Silicon
shell helper remains available. The isolated .venv-source environment must
not already exist. The helper uses PyPI's exact wheel hashes and versions in
requirements-source.lock, requires binary wheels, and runs pip check and
the non-networked synthetic smoke test. Hashes authenticate the bytes against
the reviewed lock; they do not prove supplier security or licensing.
Keep the lock synchronized with requirements.txt on updates.

Use `.venv-source/bin/python main.py --test-vault` on macOS/Linux, or
`.venv-source\Scripts\python.exe main.py --test-vault` on Windows. The
normal vault is not opened. Use a disposable master password and synthetic
accounts. The temporary test vault is removed on normal exit, not guaranteed
after a crash; backups/exports outside its temporary folder are not removed.
Test creation, account edits, import, scan, lock/unlock, backup verification
and private CSV export. Test only with fictional data, never real accounts.
Use a normal desktop session for interactive testing; offscreen smoke tests
are not a substitute for native clean-machine tests.

This source-only evaluation installs dependencies directly from their
provider rather than distributing the frozen dependency bundle. No system-wide
installation, paid signing, or public binary upload is performed. It retains
the Qt 6.12.1 advisory (CVE-2026-124650); do not load untrusted fonts.
A reviewed patched or fixed Qt version and the outstanding release gates
remain required for approving the frozen builds.

The exact Python 3.12.10 source archive is listed alongside 3.12.16 for
historical CI candidates. Fetch from python.org with the existing source
collector and verify the publisher signature separately. The 3.12.10 size
was checked against the Python.org download index and SHA-256 against the
Buildroot 2025.02.x Python package hash record. This pin does not authorize
shipping an outdated runtime or establish the corresponding build recipe.


### Guided manual rotation validation

Use `main.py --test-vault` and synthetic accounts only. Stage a generated or
custom password in Rotation, lock and reopen the vault, and check that the
staged value can be retrieved after reauthentication. A staged change keeps the
original saved credential and blocks normal edits/deletion and CSV exports.
Confirm the replacement, confirm a different verified password, or confirm
the original still works; verify the resulting local credential and Activity.
Do not report a successful external change without verifying a fresh login
yourself. The application does not contact the website. Export after resolution
and verify a backup made while a change was staged reports review required.
Check that auto-lock preferences persist and the new pages clear on lock.

This is an additive database feature. Use the updated app for any vault that
contains a staged manual replacement; earlier source versions may not
recognize it. Keep an encrypted backup. Activity is local state/history, not a
complete or tamper-evident audit trail. The Qt advisory and native release
gates still apply.
