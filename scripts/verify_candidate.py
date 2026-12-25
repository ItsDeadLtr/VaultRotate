"""Verify an archive against its external audit and checksum, not its publisher."""

import argparse
import json
import re
from pathlib import Path

if __package__ in (None, ""):
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.release_review import sha256
from scripts.payload import check_sources, verify_payload


def verify_review(review, audit):
    for filename, field in (
        ("notice-manifest.json", "notice_review"),
        ("linux-sources.json", "linux_source_manifest"),
    ):
        if json.loads((review / filename).read_bytes()) != audit[field]:
            raise ValueError("External review manifest mismatch")
    root = review / "notices"
    actual = set()
    for path in root.rglob("*"):
        if path.is_symlink():
            raise ValueError("Unexpected review link")
        if path.is_file():
            actual.add(
                (path.relative_to(root).as_posix(), path.stat().st_size, sha256(path))
            )
    expected = {
        (r["path"], r["size"], r["sha256"]) for r in audit["notice_review"]["exported"]
    }
    if not expected or actual != expected:
        raise ValueError("External notice payload mismatch")


def verify_candidate(archive, audit_path, checksum_path, sources=None):
    audit = json.loads(audit_path.read_text(encoding="utf-8"))
    build = audit["build"]
    if build["smoke_test"] != "passed":
        raise ValueError("The audit does not report a passed smoke test.")
    candidate = audit["candidate_archive"]
    if (
        candidate["filename"] != archive.name
        or candidate["size"] != archive.stat().st_size
    ):
        raise ValueError("Archive name or size does not match the audit.")
    digest = candidate["sha256"]
    if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("Invalid audit SHA-256.")
    if (
        checksum_path.read_text(encoding="utf-8").rstrip("\n")
        != f"{digest}  {archive.name}"
    ):
        raise ValueError("Checksum file does not match the audit.")
    if sha256(archive) != digest:
        raise ValueError("Archive SHA-256 does not match the audit.")
    verify_payload(archive, audit)
    if sources is None:
        raise ValueError("Source directory required")
    pins = Path(__file__).resolve().parents[1] / "third_party/upstream/sources.json"
    if json.loads(pins.read_bytes()) != audit["sources"]:
        raise ValueError("Source set differs from checkout")
    check_sources(sources, audit)
    review = archive.parent / (
        archive.name.removesuffix(".tar.gz").removesuffix(".zip") + "-review"
    )
    verify_review(review, audit)
    return build


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("audit", type=Path)
    parser.add_argument("checksum", type=Path)
    parser.add_argument("--sources", type=Path, required=True)
    args = parser.parse_args()
    try:
        build = verify_candidate(args.archive, args.audit, args.checksum, args.sources)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"Verification failed: {error}\n")
    print(f"Archive matches audit: {build['target']} {build['source_commit']}")
    print("Integrity only: publisher signature and redistribution are NOT verified.")


if __name__ == "__main__":
    main()
