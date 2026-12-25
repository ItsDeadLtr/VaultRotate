"""Evidence for desktop release review, never an automatic license approval."""
import hashlib
import json
import re
import shutil
import ssl
import sys
import sysconfig
from pathlib import Path


def sha256(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def is_notice_path(path):
    """Recognize conventional notice names inside and outside .dist-info."""
    if path.suffix.lower() in {".py", ".pyc", ".pyd", ".so", ".dll", ".dylib", ".exe"}:
        return False
    name = path.name.lower()
    return (
        any(part.lower() == "licenses" for part in path.parts[:-1])
        or bool(re.match(r"^(licen[cs]e|copying|notice|copyright)(?:[._-]|$)", name))
    )


def windows_location(path, windows_dir, system_dir, python_dir):
    """Report a location category, not a runner's absolute filesystem path."""
    path = path.resolve()
    if path.is_relative_to(system_dir.resolve()):
        return "windows-system-directory"
    if path.is_relative_to(windows_dir.resolve() / "WinSxS"):
        return "windows-component-store"
    if path.is_relative_to(python_dir.resolve()):
        return "python-installation"
    if path.is_relative_to(windows_dir.resolve()):
        return "other-windows-directory"
    return "other-build-location"


def windows_version(path):
    import win32api
    import pywintypes

    try:
        info = win32api.GetFileVersionInfo(str(path), "\\")
    except pywintypes.error:
        return {}

    def version(high, low):
        return ".".join(str(n) for n in (high >> 16, high & 65535, low >> 16, low & 65535))

    evidence = {}
    for prefix, field in (("FileVersion", "file_version"), ("ProductVersion", "product_version")):
        if prefix + "MS" in info and prefix + "LS" in info:
            evidence[field] = version(info[prefix + "MS"], info[prefix + "LS"])
    return evidence


def native_evidence(path, target):
    """Identify the exact original native file before PyInstaller modifies it."""
    evidence = {"source_sha256": sha256(path), "source_size": path.stat().st_size}
    if target.startswith("windows") and sys.platform == "win32":
        import win32api

        evidence["location"] = windows_location(
            path, Path(win32api.GetWindowsDirectory()),
            Path(win32api.GetSystemDirectory()), Path(sys.base_prefix),
        )
        evidence.update(windows_version(path))
    return evidence


def runtime_versions():
    """Report runtime-reported OpenSSL versions separately, not DLL ownership."""
    from cryptography.hazmat.backends.openssl.backend import backend

    return {
        "python_openssl": ssl.OPENSSL_VERSION,
        "cryptography_openssl": backend.openssl_version_text(),
    }


def copy_python_notices(destination):
    """Collect Python's installed license when available; absence remains visible."""
    destination.mkdir(parents=True, exist_ok=True)
    roots = [Path(sys.base_prefix), Path(sysconfig.get_path("stdlib"))]
    copied = []
    seen = set()
    for root in roots:
        for name in ("LICENSE", "LICENSE.txt", "LICENSE.md", "COPYING"):
            source = root / name
            if source.is_file() and source.resolve() not in seen:
                seen.add(source.resolve())
                output = destination / f"{len(copied):03d}-{name}"
                shutil.copyfile(source, output)
                copied.append(output.name)
    return copied


def linux_source_manifest(provenance):
    """Exact observed Debian source versions; not a corresponding-source bundle."""
    packages = {}
    for record in provenance:
        origin = record["origin"]
        if origin["kind"] != "deb":
            continue
        key = (origin["source_package"], origin["source_version"])
        packages.setdefault(key, set()).add(origin["package"])
    return [
        {"source_package": name, "source_version": version, "binary_packages": sorted(binaries)}
        for (name, version), binaries in sorted(packages.items())
    ]


def export_notice_review(notices, destination):
    """Export only bounded UTF-8 notice text, never bundled executable files.

    The input directory contains copied installed-package notices, not the app.
    Record skipped entries so a partial export cannot masquerade as complete.
    """
    destination.mkdir()
    exported, skipped = [], []
    for source in sorted(notices.rglob("*")):
        relative = source.relative_to(notices)
        if source.is_symlink():
            skipped.append({"path": relative.as_posix(), "reason": "symlink"})
            continue
        if not source.is_file():
            continue
        if source.stat().st_size > 4 * 1024 * 1024:
            skipped.append({"path": relative.as_posix(), "reason": "oversized"})
            continue
        data = source.read_bytes()
        try:
            decoded = data.decode("utf-8")
            if any(ord(char) < 32 and char not in "\t\r\n\f" for char in decoded):
                raise ValueError("control characters")
        except (UnicodeError, ValueError):
            skipped.append({"path": relative.as_posix(), "reason": "not plain UTF-8 text"})
            continue
        output = destination / "notices" / relative
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(data)
        exported.append({"path": relative.as_posix(), "size": len(data),
                         "sha256": hashlib.sha256(data).hexdigest()})
    manifest = {"status": "review-only; not license clearance",
                "exported": exported, "skipped": skipped}
    write_json(destination / "notice-manifest.json", manifest)
    return manifest
