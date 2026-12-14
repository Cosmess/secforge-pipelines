"""Verifica códigos de saída e mensagens sem conteúdo da entrada."""

import json
from pathlib import Path

import pytest

from security_pipeline.cli import MAX_INPUT_BYTES, main

ROOT = Path(__file__).resolve().parents[2]


def test_help(capsys):
    with pytest.raises(SystemExit) as result:
        main(["--help"])
    assert result.value.code == 0
    assert "validate-report" in capsys.readouterr().out


@pytest.mark.parametrize("kind", ["report", "policy"])
def test_valid_contract(kind, capsys):
    assert main([f"validate-{kind}", "--input", str(ROOT / f"tests/fixtures/{kind}.v1.json")]) == 0
    assert json.loads(capsys.readouterr().out)["scope"] == "contract_only"


@pytest.mark.parametrize("content", [b"{", b"null", b"[]", b"\xff", b"x" * (MAX_INPUT_BYTES + 1)])
def test_invalid_input(content, tmp_path, capsys):
    target = tmp_path / "invalid.json"
    target.write_bytes(content)
    assert main(["validate-report", "--input", str(target)]) == 2
    assert json.loads(capsys.readouterr().out) == {"status": "error", "code": "invalid_input"}


def test_missing_file(tmp_path):
    assert main(["validate-policy", "--input", str(tmp_path / "missing")]) == 2


def test_scan_not_implemented():
    with pytest.raises(SystemExit) as result:
        main(["scan"])
    assert result.value.code == 2
