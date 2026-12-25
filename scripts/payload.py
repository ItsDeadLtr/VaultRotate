"""Verify payloads without extracting untrusted archive members."""

import hashlib
import json
import posixpath
import re
import stat
import tarfile
import zipfile
from pathlib import Path

from .windows_bundle import prerequisite
from .collect_ubuntu_sources import check_source
from .release_review import linux_source_manifest, sha256


def check_files(root, rows):
    seen = set()
    for row in rows:
        name = row["filename"]
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", name) or name in seen:
            raise ValueError("Unsafe or duplicate source name")
        seen.add(name)
        path = root / name
        if (
            path.is_symlink()
            or not path.is_file()
            or path.stat().st_size != row["size"]
            or sha256(path) != row["sha256"]
        ):
            raise ValueError(f"Missing or invalid source: {name}")
    if not seen:
        raise ValueError("Empty source list")


def check_runtime_source_pins(audit):
    """Reject a source set that omits the reported Python or Qt release.

    Version presence is necessary, but not sufficient for build correspondence.
    """
    names = {row["filename"] for row in audit["sources"]}
    python = audit["build"]["python"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", python):
        raise ValueError("Invalid Python runtime version")
    if not {f"Python-{python}.tar.xz", f"Python-{python}.tgz"} & names:
        raise ValueError(f"Missing source pin for Python {python}")
    qt = re.match(r"Qt ([0-9]+\.[0-9]+\.[0-9]+) ", audit["build"]["qt_build"])
    if not qt:
        raise ValueError("Unrecognized Qt runtime build")
    version = qt.group(1)
    required = {f"qtbase-everywhere-src-{version}.tar.xz",
                f"pyside-setup-everywhere-src-{version}.tar.xz"}
    if not required <= names:
        raise ValueError(f"Missing source pins for Qt/PySide {version}")


def check_sources(root, audit):
    check_runtime_source_pins(audit)
    check_files(root, audit["sources"])
    if audit["build"]["target"] == "linux-x64":
        ubuntu = root / "ubuntu"
        report = json.loads((ubuntu / "source-download-report.json").read_bytes())
        expected = audit["linux_source_manifest"]
        if not expected or len(report) != len(expected):
            raise ValueError("Incomplete Ubuntu source set")
        for item, row in zip(expected, report, strict=True):
            name, version = item["source_package"], item["source_version"]
            directory = name + "-" + hashlib.sha256(version.encode()).hexdigest()[:16]
            folder = ubuntu / directory
            if (
                not re.fullmatch("[a-z0-9][a-z0-9+.-]+", name)
                or folder.is_symlink()
                or row["directory"] != directory
                or row["source_package"] != name
                or row["source_version"] != version
                or row["status"] != "content-hashes-verified"
                or check_source(folder, name, version) != row["files"]
            ):
                raise ValueError("Ubuntu source mismatch")


def index(rows):
    result = {r["path"]: r for r in rows}
    if not result or len(result) != len(rows):
        raise ValueError("Empty or duplicate inventory")
    return result


def verify_payload(archive, audit):
    build = audit["build"]
    commit, target = build["source_commit"], build["target"]
    if not re.fullmatch("[0-9a-f]{40}", commit) or target not in {
        "windows-x64",
        "linux-x64",
        "macos-arm64",
        "macos-x64",
    }:
        raise ValueError("Invalid build identity")
    windows = target == "windows-x64"
    base = f"VaultRotate-{build['version']}-{target}-{commit[:12]}-candidate"
    if archive.name != base + (".zip" if windows else ".tar.gz"):
        raise ValueError("Wrong archive identity")
    app = "VaultRotate.app/" if target.startswith("macos") else "VaultRotate/"
    notices = "THIRD_PARTY_NOTICES/"
    if audit["notice_review"]["skipped"]:
        raise ValueError("Skipped notice")
    texts = index(audit["notice_review"]["exported"])
    docs = index(audit["documents"])
    files = index(audit["bundle_files"])
    if windows:
        collected = [
            r["destination"]
            for r in audit["collection_provenance"]
            if r["collection"] == "onedir"
        ]
        actual = {name.removeprefix("_internal/") for name in files}
        if (
            len(collected) != len(files)
            or set(collected) != actual
            or any(prerequisite(Path(name).name) for name in actual)
            or any(r["destination"] in actual for r in audit["excluded_collection"])
        ):
            raise ValueError("Windows collection differs from payload")
    exe = (
        "VaultRotate.exe"
        if windows
        else "Contents/MacOS/VaultRotate"
        if app.endswith(".app/")
        else "VaultRotate"
    )
    if "sha256" not in files[exe] or "LICENSE" not in docs:
        raise ValueError("Missing executable or license")
    expected = {
        prefix + key: row
        for prefix, group in (("", docs), (notices, texts), (app, files))
        for key, row in group.items()
    }
    embedded = {k: v for k, v in audit.items() if k != "candidate_archive"}
    metadata = {
        "bundle-audit.json": embedded,
        "build-info.json": build,
        notices + "inventory.json": audit["installed_distributions"],
        notices + "upstream/sources.json": audit["sources"],
    }
    if not audit["sources"] or not audit["collection_provenance"]:
        raise ValueError("Missing provenance")
    if (
        linux_source_manifest(audit["collection_provenance"])
        != audit["linux_source_manifest"]
    ):
        raise ValueError("Source manifest mismatch")
    for item in audit["installed_distributions"]:
        for path in item["license_files"]:
            if path not in texts:
                raise ValueError("Missing wheel notice")
    for name in build["python_license_files"]:
        if "python-runtime/" + name not in texts:
            raise ValueError("Missing Python notice")
    for item in audit["collection_provenance"]:
        origin = item["origin"]
        if (
            "notice_file" in origin
            and texts[origin["notice_file"]]["sha256"] != origin["notice_sha256"]
        ):
            raise ValueError("Wrong native notice")
    seen = set()
    with (
        zipfile.ZipFile(archive) if windows else tarfile.open(archive, "r:gz")
    ) as package:
        for entry in package.infolist() if windows else package:
            name = entry.filename if windows else entry.name
            parts = name.removesuffix("/").split("/")
            if (
                parts[0] != base
                or any(p in ("", ".", "..") for p in parts)
                or "\\" in name
                or ":" in name
                or tuple(parts) in seen
            ):
                raise ValueError("Invalid archive path")
            seen.add(tuple(parts))
            if entry.is_dir() if windows else entry.isdir():
                continue
            path = "/".join(parts[1:])
            row = expected.pop(path, None)
            if row is None and path != "bundle-audit.json":
                raise ValueError(f"Unexpected member: {path}")
            if not windows and entry.issym():
                dest = posixpath.normpath(
                    posixpath.join(posixpath.dirname(path), entry.linkname)
                )
                if (
                    not dest.startswith(app)
                    or not row
                    or row.get("symlink") != entry.linkname
                ):
                    raise ValueError("Invalid bundle link")
                continue
            if (
                stat.S_ISLNK(entry.external_attr >> 16)
                if windows
                else not entry.isfile()
            ):
                raise ValueError("Unexpected member type")
            with (
                package.open(entry) if windows else package.extractfile(entry)
            ) as stream:
                if path in metadata:
                    data = stream.read(32 * 1024 * 1024 + 1)
                    if len(data) > 32 * 1024 * 1024 or json.loads(data) != metadata.pop(
                        path
                    ):
                        raise ValueError("Embedded metadata mismatch")
                    digest = hashlib.sha256(data).hexdigest()
                else:
                    digest = hashlib.file_digest(stream, "sha256").hexdigest()
            if row and (
                row["sha256"] != digest
                or row["size"] != (entry.file_size if windows else entry.size)
            ):
                raise ValueError(f"Member mismatch: {path}")
    if expected or metadata:
        raise ValueError("Missing archive members")
