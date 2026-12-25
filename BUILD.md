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
Actions with read-only repository access and builds and smoke-tests candidates without uploading them by default.
Only select `upload_candidates` after reviewing applicable third-party
redistribution requirements, because artifacts of a public repository may be
accessible publicly. Uploaded candidates are short-lived, not release assets. Each successful archive contains
`build-info.json` and a sibling checksum. Do not publish these as official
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
