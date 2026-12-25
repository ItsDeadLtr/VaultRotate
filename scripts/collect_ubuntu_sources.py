#!/usr/bin/env python3
"""Download and check exact Ubuntu source packages from a release audit.

Run on Ubuntu with authenticated source repositories configured. This tool
does not configure APT, elevate privileges, build sources, or publish files.
Review source licenses and completeness separately before redistribution.
"""

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def load_manifest(path):
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        if data["build"]["target"] != "linux-x64":
            raise ValueError("Expected Linux audit.")
        data = data["linux_source_manifest"]
    pairs = set()
    for item in data:
        name, version = item["source_package"], item["source_version"]
        if not re.fullmatch(r"[a-z0-9][a-z0-9+.-]+", name):
            raise ValueError(f"Invalid source package: {name}")
        if not re.fullmatch(r"(?:[0-9]+:)?[0-9][A-Za-z0-9.+~:-]*", version):
            raise ValueError(f"Invalid version: {version}")
        pairs.add((name, version))
    if not pairs:
        raise ValueError("No source packages in manifest.")
    return sorted(pairs)


def parse_dsc(path):
    """Extract Source, Version, and Checksums-Sha256 from a signed or plain DSC.

    This verifies listed content hashes, not the DSC signature. APT itself
    authenticates downloads using signed repository indexes.
    """
    fields = {}
    current = None
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("-----BEGIN PGP SIGNATURE-----"):
            break
        if line.startswith((" ", "\t")) and current:
            fields[current] += "\n" + line.strip()
        elif re.match(r"^[A-Za-z0-9-]+:", line):
            current, _, value = line.partition(":")
            fields[current] = value.strip()
        else:
            current = None
    return fields


def check_source(directory, name, version):
    files = list(directory.glob("*.dsc"))
    if len(files) != 1:
        raise ValueError("Expected exactly one .dsc.")
    dsc = files[0]
    if dsc.is_symlink() or not dsc.is_file():
        raise ValueError("Invalid DSC path.")
    fields = parse_dsc(dsc)
    if fields.get("Source") != name or fields.get("Version") != version:
        raise ValueError("DSC source name/version mismatch.")
    rows = fields["Checksums-Sha256"].strip().splitlines()
    if not rows:
        raise ValueError("No SHA256 references in DSC.")
    checked = [
        {"filename": dsc.name, "sha256": digest(dsc), "size": dsc.stat().st_size}
    ]
    seen = set()
    for row in rows:
        sha, size, filename = row.split()
        if (
            not re.fullmatch(r"[a-f0-9]{64}", sha)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+~_-]*", filename)
            or filename in seen
        ):
            raise ValueError("Unsafe or duplicate DSC reference.")
        seen.add(filename)
        path = directory / filename
        if (
            path.is_symlink()
            or not path.is_file()
            or path.stat().st_size != int(size)
            or digest(path) != sha
        ):
            raise ValueError(f"Missing or invalid source member: {filename}")
        checked.append({"filename": filename, "sha256": sha, "size": int(size)})
    return checked


def collect(pairs, destination, download):
    destination.mkdir(parents=True, exist_ok=True)
    if destination.is_symlink():
        raise ValueError("Destination must not be a symlink.")
    results = []
    for name, version in pairs:
        # Hash the full version to avoid filesystem ambiguity (epochs/colons).
        suffix = hashlib.sha256(version.encode()).hexdigest()[:16]
        folder = destination / f"{name}-{suffix}"
        record = {
            "source_package": name,
            "source_version": version,
            "directory": folder.name,
        }
        try:
            if folder.is_symlink():
                raise ValueError("Source folder is a symlink.")
            folder.mkdir(exist_ok=True)
            if download and not any(folder.iterdir()):
                subprocess.run(
                    ["apt-get", "source", "--download-only", f"{name}={version}"],
                    cwd=folder,
                    check=True,
                    timeout=1800,
                )
            record["files"] = check_source(folder, name, version)
            record["status"] = "content-hashes-verified"
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            record["status"] = "incomplete"
            record["error"] = str(error)
        results.append(record)
        (destination / "source-download-report.json").write_text(
            json.dumps(results, indent=2) + "\n", encoding="utf-8"
        )
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument(
        "--download",
        action="store_true",
        help="Contact configured APT source repositories; otherwise only verify.",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="List exact package versions without downloading.",
    )
    args = parser.parse_args()
    pairs = load_manifest(args.manifest)
    if args.list:
        for name, version in pairs:
            print(f"{name}={version}")
        return 0
    results = collect(pairs, args.destination, args.download)
    complete = sum(r["status"] == "content-hashes-verified" for r in results)
    print(
        f"{complete}/{len(results)} exact source packages verified. This is not license clearance."
    )
    return 0 if complete == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
