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


### No-cost Apple Silicon source setup

Use native Python 3.12.16 or a newer 3.12 security release from a trusted
provider, and a fresh source checkout. Run:

```sh
bash scripts/setup_macos_source.sh
```

The installer refuses to replace an existing environment, requires wheels
rather than source builds, uses exact version pins from requirements.txt and
checks the synthetic vault smoke test before printing the launch command.
These are version pins, not a complete hash-locked wheel set or proof of
dependency authenticity. No system-wide installation or paid signing is
performed. The script does not automatically open your normal vault.
Use a separate macOS test account for interactive testing. This is a
development path only until the applicable security advisory review is complete.

The exact Python 3.12.10 source archive is now listed alongside 3.12.16 for
historical CI candidates. Fetch from python.org with the existing source
collector and verify the publisher signature separately. The 3.12.10 size
was checked against the Python.org download index and SHA-256 against the
Buildroot 2025.02.x Python package hash record. This pin does not authorize
shipping an outdated runtime or establish the corresponding build recipe.
