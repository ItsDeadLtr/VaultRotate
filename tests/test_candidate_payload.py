import hashlib
import json
import zipfile

import pytest

from scripts.payload import check_files, verify_payload
from scripts.windows_bundle import filter_windows


def test_windows_filter_matches_actual_files(tmp_path):
    records = []
    internal = tmp_path / "_internal"
    internal.mkdir()
    for name in (
        "API-MS-Win-core-file-l1-1-0.DLL",
        "ucrtbase.dll",
        "VCRUNTIME140_1.dll",
        "MSVCP140.dll",
        "python312.dll",
        "win32api.pyd",
        "Qt6Gui.dll",
        "other.dll",
    ):
        (internal / name).write_bytes(b"test")
        records.append(dict(collection="onedir", destination=name))
    kept, removed = filter_windows(tmp_path, records)
    assert removed == [
        dict(r, reason=x["reason"], removed_sha256=hashlib.sha256(b"test").hexdigest())
        for r, x in zip(records[:4], removed, strict=True)
    ]
    assert kept == records[4:]
    assert sorted(p.name for p in internal.iterdir()) == sorted(
        r["destination"] for r in kept
    )


def test_unapproved_ssl_rejected(tmp_path):
    with pytest.raises(ValueError, match="OpenSSL"):
        filter_windows(
            tmp_path,
            [
                dict(
                    collection="onedir",
                    destination="libssl-3-x64.dll",
                    origin={"kind": "unresolved"},
                )
            ],
        )


def test_source_required(tmp_path):
    rows = [
        dict(filename="src.tar.gz", size=1, sha256=hashlib.sha256(b"x").hexdigest())
    ]
    with pytest.raises(ValueError):
        check_files(tmp_path, rows)
    p = tmp_path / "src.tar.gz"
    p.write_bytes(b"x")
    check_files(tmp_path, rows)
    p.write_bytes(b"y")
    with pytest.raises(ValueError):
        check_files(tmp_path, rows)


def test_zip_inventory(tmp_path):
    def row(path, data):
        return dict(path=path, sha256=hashlib.sha256(data).hexdigest(), size=len(data))

    base = "VaultRotate-1.0.0-windows-x64-aaaaaaaaaaaa-candidate"
    archive = tmp_path / (base + ".zip")
    build = dict(
        target="windows-x64",
        source_commit="a" * 40,
        version="1.0.0",
        python_license_files=["LICENSE"],
    )
    docs = {"LICENSE": b"MIT", "build-info.json": json.dumps(build).encode()}
    notices = {
        "python-runtime/LICENSE": b"license",
        "inventory.json": b"[]",
        "upstream/sources.json": b'[{"filename":"src"}]',
    }
    audit = dict(
        build=build,
        documents=[row(k, v) for k, v in docs.items()],
        notice_review=dict(
            skipped=[], exported=[row(k, v) for k, v in notices.items()]
        ),
        installed_distributions=[],
        sources=[dict(filename="src")],
        linux_source_manifest=[],
        excluded_collection=[],
        collection_provenance=[
            dict(
                collection="onedir",
                destination="VaultRotate.exe",
                origin=dict(kind="project"),
            )
        ],
        bundle_files=[row("VaultRotate.exe", b"test")],
    )
    for missing in (False, True):
        with zipfile.ZipFile(archive, "w") as out:
            for name, data in docs.items():
                out.writestr(base + "/" + name, data)
            for name, data in notices.items():
                if not missing or not name.endswith("LICENSE"):
                    out.writestr(base + "/THIRD_PARTY_NOTICES/" + name, data)
            out.writestr(base + "/VaultRotate/VaultRotate.exe", b"test")
            out.writestr(base + "/bundle-audit.json", json.dumps(audit))
        if missing:
            with pytest.raises(ValueError, match="Missing"):
                verify_payload(archive, audit)
        else:
            verify_payload(archive, audit)
            with pytest.raises(ValueError, match="Windows collection"):
                verify_payload(
                    archive,
                    dict(
                        audit, excluded_collection=[dict(destination="VaultRotate.exe")]
                    ),
                )


def test_external_notice_required(tmp_path):
    from scripts.verify_candidate import verify_review

    notice = dict(path="LICENSE", size=1, sha256=hashlib.sha256(b"x").hexdigest())
    audit = dict(notice_review=dict(exported=[notice]), linux_source_manifest=[])
    (tmp_path / "notice-manifest.json").write_text(json.dumps(audit["notice_review"]))
    (tmp_path / "linux-sources.json").write_text("[]")
    (tmp_path / "notices").mkdir()
    path = tmp_path / "notices/LICENSE"
    path.write_bytes(b"x")
    verify_review(tmp_path, audit)
    path.unlink()
    with pytest.raises(ValueError, match="notice payload"):
        verify_review(tmp_path, audit)
