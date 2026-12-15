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
