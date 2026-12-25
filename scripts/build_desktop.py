"""Build and smoke-test an unsigned native desktop candidate.

Run in a clean Python 3.12 build venv from a committed Git checkout.
This script never publishes a release or accesses an existing vault.
"""

import hashlib
import importlib.metadata as metadata
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from vaultrotate.version import APP_VERSION  # noqa: E402
from scripts.payload import verify_payload  # noqa: E402
from scripts.windows_bundle import filter_windows  # noqa: E402
from scripts.bundle_provenance import collect_provenance  # noqa: E402
from scripts.release_review import (  # noqa: E402
    copy_python_notices, export_notice_review, is_notice_path,
    linux_source_manifest, runtime_versions, write_json,
)


def command(*args, capture=False, **kwargs):
    result = subprocess.run(
        args, cwd=ROOT, check=True, text=True, capture_output=capture, **kwargs
    )
    return result.stdout.strip() if capture else None


def native_target():
    system = {"Darwin": "macos", "Windows": "windows", "Linux": "linux"}.get(
        platform.system()
    )
    arch = {"amd64": "x64", "x86_64": "x64", "arm64": "arm64", "aarch64": "arm64"}.get(
        platform.machine().lower()
    )
    if (system, arch) not in {
        ("macos", "arm64"), ("macos", "x64"), ("windows", "x64"), ("linux", "x64")
    }:
        raise SystemExit("Unsupported native build target.")
    return f"{system}-{arch}"


def platform_bundle_options(target):
    """Extra PyInstaller options for native platform dependencies."""
    if target.startswith("windows"):
        # pywin32 loads this module at runtime when converting FILETIME
        # values, including GetFileInformationByHandle during lock validation.
        return ["--hidden-import", "win32timezone"]
    if target.startswith("macos"):
        return ["--osx-bundle-identifier", "com.deadltr.vaultrotate", "--exclude-module", "readline"]
    if target.startswith("linux"):
        return ["--exclude-module", "readline"]
    return []


def platform_icon(logo, target):
    """Use checked-in native icons; no image conversion in release builds."""
    suffix = ".ico" if target.startswith("windows") else ".icns" if target.startswith("macos") else None
    if suffix is None:
        return None
    icon = logo.with_suffix(suffix)
    expected = b"\x00\x00\x01\x00" if suffix == ".ico" else b"icns"
    with icon.open("rb") as file:
        if file.read(4) != expected:
            raise ValueError(f"Invalid native icon: {icon.name}")
    return icon


def copy_license_inventory(destination):
    """Copy wheel-provided notices for review; this is not a complete SBOM."""
    destination.mkdir()
    inventory = []
    for dist in sorted(metadata.distributions(), key=lambda d: d.metadata["Name"].lower()):
        name = dist.metadata["Name"]
        safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", name)
        copied = []
        distribution_root = Path(dist.locate_file("")).resolve()
        for entry in dist.files or ():
            entry_path = Path(entry)
            if not is_notice_path(entry_path):
                continue
            source = Path(dist.locate_file(entry))
            if not source.is_file() or not source.resolve().is_relative_to(distribution_root):
                continue
            package_dir = destination / f"{safe_name}-{dist.version}"
            package_dir.mkdir(exist_ok=True)
            output = package_dir / f"{len(copied):03d}-{entry_path.name}"
            shutil.copyfile(source, output)
            copied.append(output.relative_to(destination).as_posix())
        inventory.append({
            "name": name,
            "version": dist.version,
            "license_expression": dist.metadata.get("License-Expression"),
            "license_metadata": dist.metadata.get("License"),
            "license_classifiers": [c for c in dist.metadata.get_all("Classifier", [])
                                    if c.startswith("License ::")],
            "license_files": copied,
        })
    (destination / "inventory.json").write_text(
        json.dumps(inventory, indent=2) + "\n", encoding="utf-8"
    )


def inspect_bundle(bundle):
    """Record the real frozen contents, not just installed Python wheels."""
    files = []
    for path in sorted(bundle.rglob("*")):
        relative = path.relative_to(bundle).as_posix()
        lower = "/" + relative.lower()
        if any(fragment in lower for fragment in (
            "virtualkeyboard", "qt6pdf", "qtpdf", "/qpdf.", "/libqpdf.",
            "qt6webengine", "qtwebengine",
        )):
            raise RuntimeError(f"Unexpected unused Qt component in bundle: {relative}")
        if path.name.lower().startswith(("libreadline", "readline.")):
            raise RuntimeError(f"Unexpected unused GNU Readline component: {relative}")
        if path.is_symlink():
            target = os.readlink(path)
            if Path(target).is_absolute():
                raise RuntimeError(f"Unexpected absolute bundle symlink: {relative}")
            files.append({"path": relative, "symlink": target})
        elif path.is_file():
            with path.open("rb") as file:
                digest = hashlib.file_digest(file, "sha256").hexdigest()
            files.append({"path": relative, "size": path.stat().st_size, "sha256": digest})
    return files


def build():
    if sys.version_info[:2] != (3, 12):
        raise SystemExit("Build with Python 3.12.")
    commit = command("git", "rev-parse", "HEAD", capture=True)
    if command("git", "status", "--porcelain", "--untracked-files=no", capture=True):
        raise SystemExit("Commit all tracked source changes before building.")

    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?", APP_VERSION):
        raise SystemExit("Invalid application version.")
    target = native_target()
    name = f"VaultRotate-{APP_VERSION}-{target}-{commit[:12]}-candidate"
    artifacts = ROOT / "artifacts"
    artifacts.mkdir(exist_ok=True)
    extension = ".zip" if target.startswith("windows") else ".tar.gz"
    archive = artifacts / (name + extension)
    checksum = artifacts / (archive.name + ".sha256")
    if archive.exists() or checksum.exists() or (artifacts / (name + "-review")).exists():
        raise SystemExit("Candidate already exists; move it before rebuilding.")

    logo = ROOT / "vaultrotate" / "assets" / "vaultrotate.png"
    build_root = ROOT / "build" / "desktop"
    dist_root = ROOT / "dist" / "desktop"
    build_root.mkdir(parents=True, exist_ok=True)
    dist_root.mkdir(parents=True, exist_ok=True)

    with TemporaryDirectory(prefix="candidate-", dir=build_root) as temporary:
        work = Path(temporary)
        icon = platform_icon(logo, target)
        args = [
            sys.executable, "-m", "PyInstaller",
            "--noconfirm", "--clean", "--noupx", "--onedir", "--windowed",
            "--name", "VaultRotate",
            "--distpath", str(dist_root),
            "--workpath", str(work / "objects"),
            "--specpath", str(work),
            "--add-data", f"{logo}{os.pathsep}vaultrotate/assets",
            "--collect-data", "zxcvbn",
            "--exclude-module", "PIL",
        ]
        if icon:
            args.extend(("--icon", str(icon)))
        args.extend(platform_bundle_options(target))
        args.append(str(ROOT / "main.py"))
        env = os.environ.copy()
        if target.startswith("windows"):
            system = Path(os.environ["SystemRoot"])
            env["PATH"] = os.pathsep.join(map(str, [
                Path(sys.executable).parent, Path(sys.base_prefix) / "DLLs",
                system / "System32", system,
            ]))
        command(*args, env=env)

        bundle = dist_root / ("VaultRotate.app" if target.startswith("macos") else "VaultRotate")
        executable = (
            bundle / "Contents" / "MacOS" / "VaultRotate"
            if target.startswith("macos")
            else bundle / ("VaultRotate.exe" if target.startswith("windows") else "VaultRotate")
        )
        if not executable.is_file():
            raise RuntimeError("Expected packaged executable was not created.")

        staging = work / name
        staging.mkdir()
        notices = staging / "THIRD_PARTY_NOTICES"
        copy_license_inventory(notices)
        provenance = collect_provenance(work, ROOT, target, notices / "native")
        excluded = []
        if target.startswith("windows"):
            provenance, excluded = filter_windows(bundle, provenance)
            env["PATH"] = os.pathsep.join(map(str, [system / "System32", system]))
        candidate = staging / bundle.name
        shutil.copytree(bundle, candidate, symlinks=True)
        bundle_files = inspect_bundle(candidate)
        candidate_exe = candidate / executable.relative_to(bundle)
        print(f"Running isolated frozen application smoke test: {target}", flush=True)
        smoke_log = work / "smoke-test.log"
        smoke_env = {**env, "VAULTROTATE_SMOKE_LOG": str(smoke_log)}
        try:
            command(str(candidate_exe), "--self-test", timeout=120, env=smoke_env)
        finally:
            print("Frozen application smoke test diagnostics:", flush=True)
            if smoke_log.is_file():
                print(smoke_log.read_text(encoding="utf-8", errors="replace"), flush=True)
            else:
                print("No diagnostic log was created; the executable may have "
                      "failed before entering the smoke test.", flush=True)

        for filename in ("LICENSE", "README.md", "PRIVACY.md", "SECURITY.md", "BUILD.md", "CODE_SIGNING.md", "REDISTRIBUTION.md"):
            shutil.copy2(ROOT / filename, staging / filename)
        shutil.copytree(ROOT / "third_party" / "license-texts", notices / "license-texts")
        python_notices = copy_python_notices(notices / "python-runtime")
        shutil.copytree(ROOT / "third_party" / "upstream", notices / "upstream")
        review = work / (name + "-review")
        notice_manifest = export_notice_review(notices, review)
        source_manifest = linux_source_manifest(provenance)
        write_json(review / "linux-sources.json", source_manifest)
        build_info = {
            "version": APP_VERSION,
            "source_commit": commit,
            "target": target,
            "platform": platform.platform(),
            "python": platform.python_version(),
            "pyinstaller": metadata.version("pyinstaller"),
            "smoke_test": "passed",
            "distribution_signature": "not verified; candidate only",
            "runtime_versions": runtime_versions(),
            "qt_build": command(sys.executable, "-c",
                                "from PySide6.QtCore import QLibraryInfo; print(QLibraryInfo.build())",
                                capture=True),
            "python_license_files": python_notices,
        }
        (staging / "build-info.json").write_text(
            json.dumps(build_info, indent=2) + "\n", encoding="utf-8"
        )
        (staging / "CANDIDATE.txt").write_text(
            "Unreleased test candidate, not a signed or notarized installer.\n"
            "Do not rely on it as your sole password store.\n"
            "Third-party redistribution requirements still require review.\n",
            encoding="utf-8",
        )

        # Audit metadata is safe to share for review before binary upload.
        # It contains only relative bundle paths, hashes and wheel metadata.
        audit = {
            "build": build_info,
            "bundle_files": bundle_files,
            "collection_provenance": provenance,
            "excluded_collection": excluded,
            "sources": json.loads((notices / "upstream/sources.json").read_bytes()),
            "documents": [item for item in inspect_bundle(staging) if "/" not in item["path"]],
            "notice_review": notice_manifest,
            "linux_source_manifest": source_manifest,
            "installed_distributions": json.loads(
                (staging / "THIRD_PARTY_NOTICES" / "inventory.json").read_text(encoding="utf-8")
            ),
        }
        audit_json = json.dumps(audit, indent=2) + "\n"
        (staging / "bundle-audit.json").write_text(audit_json, encoding="utf-8")

        temporary_archive = work / archive.name
        if target.startswith("windows"):
            if any(path.is_symlink() for path in staging.rglob("*")):
                raise RuntimeError("Unexpected symlink in Windows bundle.")
            shutil.make_archive(
                str(temporary_archive.with_suffix("")), "zip",
                root_dir=work, base_dir=name,
            )
        else:
            # Preserve executable permission bits and PyInstaller's symlinks.
            with tarfile.open(temporary_archive, "w:gz", compresslevel=5, dereference=False) as tar:
                tar.add(staging, arcname=name)

        if command("git", "status", "--porcelain", "--untracked-files=no", capture=True):
            raise RuntimeError("Tracked source changed during the build.")
        if command("git", "rev-parse", "HEAD", capture=True) != commit:
            raise RuntimeError("Source commit changed during the build.")

        with temporary_archive.open("rb") as file:
            digest = hashlib.file_digest(file, "sha256").hexdigest()
        verify_payload(temporary_archive, audit)
        # Both files are produced only after the frozen smoke test succeeds.
        shutil.move(temporary_archive, archive)
        checksum.write_text(f"{digest}  {archive.name}\n", encoding="utf-8")
        # The sidecar can bind the exact archive bytes; the in-archive audit
        # cannot include its own archive's digest without a circular dependency.
        audit["candidate_archive"] = {"filename": archive.name, "sha256": digest,
                                      "size": archive.stat().st_size}
        write_json(artifacts / (name + "-audit.json"), audit)
        shutil.move(review, artifacts / review.name)

    print(f"Build candidate: {archive}")
    print(f"SHA-256: {digest}")


if __name__ == "__main__":
    build()
