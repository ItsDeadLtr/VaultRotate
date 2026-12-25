"""Policy for Windows 10/11 x64 onedir builds."""

import re
from pathlib import Path

from .release_review import sha256


def prerequisite(name):
    name = name.lower()
    if name == "ucrtbase.dll" or re.fullmatch(r"api-ms-win-[a-z0-9-]+\.dll", name):
        return "Windows system runtime"
    if re.fullmatch(
        r"(?:msvcp|vcruntime|concrt)140(?:_[12]|_atomic_wait|_codecvt_ids)?\.dll", name
    ):
        return "Microsoft Visual C++ x64 prerequisite"
    return None


def filter_windows(bundle, records):
    kept, excluded = [], []
    for row in records:
        if row["collection"] != "onedir":
            kept.append(row)
            continue
        dest = Path(row["destination"])
        if dest.is_absolute() or ".." in dest.parts or dest.drive:
            raise ValueError("Invalid TOC destination")
        path = bundle / "_internal" / dest
        reason = prerequisite(dest.name)
        if reason:
            if path.is_symlink() or not path.resolve().is_relative_to(bundle.resolve()):
                raise ValueError("Unexpected runtime link")
            excluded.append(dict(row, reason=reason, removed_sha256=sha256(path)))
            path.unlink()
            continue
        if (
            dest.name.lower().startswith(("libcrypto", "libssl"))
            and dest.suffix.lower() == ".dll"
        ):
            if (
                row["origin"]["kind"] != "python-installation"
                or dest.name.lower() not in {"libcrypto-3.dll", "libssl-3.dll"}
                or sha256(path) != row["native_evidence"]["source_sha256"]
            ):
                raise ValueError(f"Unapproved Windows OpenSSL input: {dest}")
        kept.append(row)
    if any(prerequisite(p.name) for p in bundle.rglob("*")):
        raise ValueError("Unmapped app-local runtime")
    return kept, excluded
