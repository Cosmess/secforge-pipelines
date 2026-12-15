"""Contratos SBOM reais, sanitização e execução limitada."""

import copy
import hashlib
import json
import sys
from pathlib import Path

import pytest
from jsonschema import Draft7Validator, FormatChecker
from referencing import Registry, Resource

from security_pipeline import sbom
from security_pipeline.cli import main
from security_pipeline.execution import Tool

ROOT = Path(__file__).parents[1]


def raw_bom():
    return json.loads((ROOT / "tests/fixtures/sbom/syft-nodejs.json").read_text())


def validate_official(bom):
    root = ROOT / "schemas/vendor/cyclonedx-1.6"
    registry = Registry()
    for path in root.glob("*.schema.json"):
        data = json.loads(path.read_text())
        registry = registry.with_resource(data["$id"], Resource.from_contents(data))
    schema = json.loads((root / "bom-1.6.schema.json").read_text())
    Draft7Validator(schema, registry=registry, format_checker=FormatChecker()).validate(bom)


def test_real_inventory_validates_official_schema():
    bom = sbom.sanitize_bom(raw_bom())
    validate_official(bom)
    assert ("is-number", "7.0.0") in {(c["name"], c["version"]) for c in bom["components"]}
    raw = json.dumps(bom)
    for field in ["evidence", "properties", "author", "license", "/package-lock.json", "/Users/"]:
        assert field not in raw


def test_unknown_metadata_never_published():
    data = raw_bom()
    data["metadata"]["properties"] = [{"name": "secret", "value": "SENTINEL_NEVER_PUBLISH"}]
    for item in data["components"]:
        item["description"] = "SENTINEL_NEVER_PUBLISH"
    assert "SENTINEL" not in json.dumps(sbom.sanitize_bom(data))
    first = sbom.sanitize_bom(data)
    data["components"] = list(reversed(data["components"]))
    assert first["components"] == sbom.sanitize_bom(data)["components"]
    data["components"].append(copy.deepcopy(data["components"][0]))
    assert first["components"] == sbom.sanitize_bom(data)["components"]


@pytest.mark.parametrize(
    "mode", ["format", "version", "components", "type", "name", "package-version", "purl", "empty"]
)
def test_invalid_inventory_rejected(mode):
    d = raw_bom()
    if mode == "format":
        d["bomFormat"] = "other"
    if mode == "version":
        d["specVersion"] = "9.0"
    if mode == "components":
        d["components"] = None
    if mode == "type":
        d["components"][0]["type"] = "hardware"
    if mode == "name":
        d["components"][0]["name"] = "../untrusted token"
    if mode == "package-version":
        d["components"][0]["version"] = "bad version"
    if mode == "purl":
        d["components"][0]["purl"] = "https://credential:token@example.com"
    if mode == "empty":
        d["components"] = []
    with pytest.raises(ValueError):
        sbom.sanitize_bom(d)


@pytest.mark.parametrize("mode", ["good", "timeout", "exit", "bad-json", "version", "no-packages"])
def test_execution_and_cli(tmp_path, monkeypatch, mode, capsys):
    repo = tmp_path / "consumer"
    repo.mkdir()
    (repo / "package-lock.json").write_text("{}")
    binary = Path(sys.executable).resolve()
    tool = Tool(
        path=str(binary), sha256="sha256:" + hashlib.sha256(binary.read_bytes()).hexdigest()
    )

    def capture(args, cwd, home, timeout):
        if args[-1] == "version":
            return "completed", 0, b"bad" if mode == "version" else b"Version: 1.57.2"
        assert "--config" in args and "dir:." in args
        if mode == "timeout":
            return "timeout", -9, b""
        if mode == "exit":
            return "completed", 2, b""
        if mode == "bad-json":
            return "completed", 0, b"{"
        data = raw_bom()
        if mode == "no-packages":
            data["components"] = []
        return "completed", 0, json.dumps(data).encode()

    monkeypatch.setattr(sbom, "capture", capture)
    output = tmp_path / "sbom.json"
    code = main(
        [
            "sbom",
            "--repo",
            str(repo),
            "--binary",
            str(binary),
            "--binary-sha256",
            tool.sha256,
            "--output",
            str(output),
        ]
    )
    assert code == (0 if mode == "good" else 3 if mode == "no-packages" else 2)
    if mode == "good":
        validate_official(json.loads(output.read_text()))
        assert (
            json.loads(output.with_suffix(".status.json").read_text())["scope"] == "inventory_only"
        )
        assert "inventory_only" in capsys.readouterr().out
    else:
        assert not output.exists()
    with pytest.raises(ValueError):
        sbom.generate_sbom(repo, tool, repo / "sbom.json")
