"""Collect source ownership evidence from PyInstaller's pinned build records.

This is a review aid, not an SBOM or proof of license compliance. Never export
absolute runner paths, environment variables, or contents of native binaries.
"""
import ast
import hashlib
import importlib.metadata as metadata
import os
import shutil
import subprocess
import sys
import sysconfig
from pathlib import Path

from scripts.release_review import native_evidence


def read_toc(path, index=0):
    data = ast.literal_eval(path.read_text(encoding="utf-8"))
    entries = data[index]
    if not isinstance(entries, list) or any(
        not isinstance(entry, tuple) or len(entry) != 3
        or not all(isinstance(value, str) for value in entry)
        for entry in entries
    ):
        raise ValueError(f"Unexpected PyInstaller TOC format: {path.name}")
    return entries


def wheel_owners():
    owners = {}
    for dist in metadata.distributions():
        for entry in dist.files or ():
            path = Path(dist.locate_file(entry))
            owners.setdefault(path.resolve(), []).append({
                "package": dist.metadata["Name"], "version": dist.version,
            })
    return owners


def dpkg_origin(path, notices, copyright_root=Path('/usr/share/doc')):
    """Identify installed Debian/Ubuntu package and copy its copyright notice."""
    if not shutil.which("dpkg-query"):
        return None
    candidates = [str(path), str(path.resolve())]
    for candidate in tuple(candidates):
        if candidate.startswith("/usr/lib/"):
            candidates.append(candidate.removeprefix("/usr"))
        elif candidate.startswith("/lib/"):
            candidates.append("/usr" + candidate)

    found = set()
    for candidate in dict.fromkeys(candidates):
        result = subprocess.run(["dpkg-query", "-S", candidate],
                                capture_output=True, text=True, check=False)
        if result.returncode == 0:
            for line in result.stdout.splitlines():
                owner, sep, file_path = line.partition(": ")
                if sep and file_path == candidate:
                    found.update(owner.split(", "))
    if len(found) != 1:
        return None

    package = next(iter(found))
    result = subprocess.run(
        ["dpkg-query", "-W",
         "-f=${binary:Package}\t${Version}\t${source:Package}\t${source:Version}", package],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        return None
    fields = result.stdout.split("\t")
    if len(fields) != 4:
        return None
    binary, version, source, source_version = fields
    origin = {"kind": "deb", "package": binary, "version": version,
              "source_package": source, "source_version": source_version}
    # Package names are from dpkg metadata, not arbitrary path inputs.
    name = binary.split(":")[0]
    if not name or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789+.-" for c in name):
        return origin
    copyright_file = copyright_root / name / "copyright"
    if copyright_file.is_file():
        destination = notices / (name + "-copyright.txt")
        shutil.copyfile(copyright_file, destination)
        origin["notice_file"] = "native/" + destination.name
        origin["notice_sha256"] = hashlib.sha256(destination.read_bytes()).hexdigest()
    return origin


def classify_source(path, owners, work, root, target, notices):
    resolved = path.resolve()
    if resolved in owners:
        return {"kind": "python-distribution", "owners": owners[resolved]}
    if resolved.is_relative_to(work.resolve()):
        return {"kind": "build-generated"}
    if resolved.is_relative_to(root.resolve()):
        return {"kind": "project"}
    if resolved.is_relative_to(Path(sysconfig.get_path("stdlib")).resolve()):
        return {"kind": "python-standard-library", "version": sys.version.split()[0]}
    if target.startswith("linux"):
        package = dpkg_origin(path, notices)
        if package is not None:
            return package
    # Homebrew Cellar entries encode formula and exact installed version.
    parts = resolved.parts
    if target.startswith("macos") and "Cellar" in parts:
        index = parts.index("Cellar")
        if len(parts) > index + 2:
            return {"kind": "homebrew", "package": parts[index + 1],
                    "version": parts[index + 2]}
    if resolved.is_relative_to(Path(sys.base_prefix).resolve()):
        return {"kind": "python-installation", "version": sys.version.split()[0]}
    return {"kind": "unresolved"}


def collect_provenance(work, root, target, notices):
    """Map collection and PYZ entries to their original package where known."""
    notices.mkdir(parents=True, exist_ok=True)
    owners = wheel_owners()
    cache = {}
    native_cache = {}
    toc_root = work / "objects" / "VaultRotate"
    records = []
    for filename, index, collection in (
        ("COLLECT-00.toc", 0, "onedir"),
        ("PYZ-00.toc", 1, "python-archive"),
    ):
        for destination, source, kind in read_toc(toc_root / filename, index):
            if kind in {"SYMLINK", "DEPENDENCY"} or source == "-":
                continue
            path = Path(source)
            if path not in cache:
                cache[path] = classify_source(path, owners, work, root, target, notices)
            # Expose only names relative to the collection, not host paths.
            if Path(destination).is_absolute() or ".." in Path(destination).parts:
                raise ValueError("Unexpected absolute or escaping collection destination")
            record = {
                "collection": collection,
                "destination": destination.replace(os.sep, "/"),
                "type": kind,
                "source_filename": path.name,
                "origin": cache[path],
            }
            if kind in {"BINARY", "EXTENSION"}:
                if path not in native_cache:
                    native_cache[path] = native_evidence(path, target)
                record["native_evidence"] = native_cache[path]
            records.append(record)
    return records
