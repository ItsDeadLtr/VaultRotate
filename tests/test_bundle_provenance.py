import pytest

from scripts.bundle_provenance import read_toc, classify_source


def test_toc_reads_literal_entries(tmp_path):
    path = tmp_path / "COLLECT-00.toc"
    entries = [("native.so", "/some/path/native.so", "BINARY")]
    path.write_text(repr((entries,)), encoding="utf-8")
    assert read_toc(path) == entries


def test_toc_does_not_execute_python(tmp_path):
    path = tmp_path / "bad.toc"
    path.write_text("print('unexpected')", encoding="utf-8")
    with pytest.raises(ValueError):
        read_toc(path)


def test_origin_uses_wheel_ownership_without_host_path(tmp_path):
    source = tmp_path / "private" / "extension.so"
    owners = {source.resolve(): [{"package": "example", "version": "1.2"}]}
    assert classify_source(source, owners, tmp_path / "work",
                           tmp_path, "linux-x64", tmp_path) == {
        "kind": "python-distribution", "owners": owners[source.resolve()]
    }


def test_build_generated_origin(tmp_path):
    work = tmp_path / "build"
    assert classify_source(work / "compiled.zip", {}, work, tmp_path,
                           "linux-x64", tmp_path) == {"kind": "build-generated"}


def test_dpkg_source_package_and_notice(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from scripts import bundle_provenance

    binary = tmp_path / "libexample.so"
    binary.touch()
    docs = tmp_path / "docs"
    notice = docs / "libexample" / "copyright"
    notice.parent.mkdir(parents=True)
    notice.write_text("Synthetic copyright notice", encoding="utf-8")
    notices = tmp_path / "notices"
    notices.mkdir()

    monkeypatch.setattr(bundle_provenance.shutil, "which", lambda _: "dpkg-query")

    def run(args, **kwargs):
        if args[1] == "-S":
            return SimpleNamespace(returncode=0, stdout=f"libexample:amd64: {binary}\n")
        assert args[-1] == "libexample:amd64"
        return SimpleNamespace(returncode=0, stdout="libexample:amd64\t1.0-2\texample\t1.0-2")

    monkeypatch.setattr(bundle_provenance.subprocess, "run", run)
    origin = bundle_provenance.dpkg_origin(binary, notices, docs)
    assert origin["kind"] == "deb"
    assert origin["source_package"] == "example"
    assert origin["source_version"] == "1.0-2"
    assert origin["notice_file"] == "native/libexample-copyright.txt"
    assert (notices / "libexample-copyright.txt").read_bytes() == notice.read_bytes()
    assert str(tmp_path) not in repr(origin)
