"""Integridade e extração restrita do ZIP oficial, sem acesso à rede."""

import hashlib
import importlib.util
import io
import json
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]


@pytest.mark.parametrize("scenario", ["valid", "digest", "symlink", "duplicate", "missing"])
def test_nuclei_zip_integrity_and_exact_member(tmp_path, monkeypatch, scenario):
    spec = importlib.util.spec_from_file_location("bootstrap", ROOT / "scripts/ci_bootstrap.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as stream:
        if scenario != "missing":
            item = zipfile.ZipInfo("nuclei")
            item.external_attr = (0o120777 if scenario == "symlink" else 0o100755) << 16
            stream.writestr(item, b"verified-binary")
            if scenario == "duplicate":
                with pytest.warns(UserWarning):
                    stream.writestr("nuclei", b"duplicate")
        stream.writestr("../outside", b"must-not-extract")
    payload = raw.getvalue()
    central = tmp_path / "central"
    (central / "tools").mkdir(parents=True)
    (central / "tools/scanners-linux.json").write_text(
        json.dumps(
            {
                "nuclei": {
                    "url": "https://github.com/fixed-release",
                    "sha256": "0" * 64
                    if scenario == "digest"
                    else hashlib.sha256(payload).hexdigest(),
                    "member": "nuclei",
                }
            }
        )
    )
    monkeypatch.setattr(module, "ROOT", central)
    monkeypatch.setattr(module.urllib.request, "urlopen", lambda *a, **kw: io.BytesIO(payload))
    destination = tmp_path / "installed"
    if scenario == "valid":
        binary = module.install("nuclei", destination)
        assert binary.read_bytes() == b"verified-binary"
        assert binary.stat().st_mode & 0o111
    else:
        with pytest.raises(ValueError):
            module.install("nuclei", destination)
        assert not (destination / "nuclei").exists()
    assert not (tmp_path / "outside").exists()


def load_bootstrap():
    spec = importlib.util.spec_from_file_location("bootstrap_tar", ROOT / "scripts/ci_bootstrap.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_conftest_manifest_matches_integrity_and_release_pin():
    manifest = json.loads((ROOT / "tools/scanners-linux.json").read_text())["conftest"]
    integrity = {
        item["archive"]: item["sha256"]
        for item in json.loads((ROOT / "tools/conftest-integrity.json").read_text())
    }
    assert manifest["url"].startswith(
        "https://github.com/open-policy-agent/conftest/releases/download/v0.71.1/"
    )
    assert integrity[manifest["url"].rsplit("/", 1)[1]] == manifest["sha256"]
    assert manifest["member"] == "conftest"


@pytest.mark.parametrize("scenario", ["valid", "digest", "missing", "symlink"])
def test_conftest_tar_integrity_and_exact_member(tmp_path, monkeypatch, scenario):
    import tarfile

    module = load_bootstrap()
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w:gz") as stream:
        if scenario != "missing":
            info = tarfile.TarInfo("conftest")
            if scenario == "symlink":
                info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
                stream.addfile(info)
            else:
                info.size = len(b"verified-binary")
                stream.addfile(info, io.BytesIO(b"verified-binary"))
        other = tarfile.TarInfo("../outside")
        other.size = 4
        stream.addfile(other, io.BytesIO(b"nope"))
    payload = raw.getvalue()
    central = tmp_path / "central"
    (central / "tools").mkdir(parents=True)
    (central / "tools/scanners-linux.json").write_text(
        json.dumps(
            {
                "conftest": {
                    "url": "https://github.com/fixed-release",
                    "sha256": "0" * 64
                    if scenario == "digest"
                    else hashlib.sha256(payload).hexdigest(),
                    "member": "conftest",
                }
            }
        )
    )
    monkeypatch.setattr(module, "ROOT", central)
    monkeypatch.setattr(module.urllib.request, "urlopen", lambda *a, **kw: io.BytesIO(payload))
    destination = tmp_path / "installed"
    if scenario == "valid":
        assert module.install("conftest", destination).read_bytes() == b"verified-binary"
        assert not (tmp_path / "outside").exists()
    else:
        with pytest.raises((ValueError, KeyError)):
            module.install("conftest", destination)
        assert not (destination / "conftest").exists()
