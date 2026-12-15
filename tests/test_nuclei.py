"""Transporte HTTP local, parser real e falhas sem falso PASS."""

import hashlib
import json
import sys
from pathlib import Path
from urllib.request import urlopen

import pytest

from security_pipeline import nuclei
from security_pipeline.cli import main
from security_pipeline.execution import Tool

ROOT = Path(__file__).parents[1]


def fixture():
    return json.loads((ROOT / "tests/fixtures/nuclei/lab-match.json").read_text())


def test_real_parser_omits_sensitive_fields():
    data = fixture()
    data["response"] = "SENTINEL_NEVER_PUBLISH"
    data["request"] = "SENTINEL_NEVER_PUBLISH"
    fs = nuclei.parse_findings(json.dumps(data).encode(), "http://127.0.0.1:45678")
    assert len(fs) == 1 and fs[0].category == "dast"
    assert "SENTINEL" not in fs[0].model_dump_json()
    assert "127.0.0.1" not in fs[0].model_dump_json()
    assert nuclei.parse_findings(b"", "http://127.0.0.1:45678") == []
    assert (
        len(
            nuclei.parse_findings(
                (json.dumps(data) + "\n" + json.dumps(data)).encode(), "http://127.0.0.1:45678"
            )
        )
        == 1
    )


@pytest.mark.parametrize(
    "key,value",
    [
        ("template-id", "unknown"),
        ("type", "code"),
        ("matched-at", "http://external/health"),
        ("info", {"severity": "critical"}),
        ("info", None),
        ("info", []),
    ],
)
def test_unexpected_results_rejected(key, value):
    d = fixture()
    d[key] = value
    with pytest.raises(ValueError):
        nuclei.parse_findings(json.dumps(d).encode(), "http://127.0.0.1:45678")


@pytest.mark.parametrize("raw", [b"[]", b"null", b"42"])
def test_non_object_results_rejected(raw):
    with pytest.raises(ValueError):
        nuclei.parse_findings(raw, "http://127.0.0.1:45678")


@pytest.mark.parametrize(
    "mode,execution,expected",
    [
        ("safe", "valid", "pass"),
        ("vulnerable", "valid", "fail"),
        ("safe", "no-http", "incomplete"),
        ("safe", "timeout", "incomplete"),
        ("safe", "invalid-json", "incomplete"),
        ("safe", "version", "incomplete"),
        ("safe", "unexpected", "incomplete"),
        ("safe", "bad-exit", "incomplete"),
    ],
)
def test_runner_and_cli(tmp_path, monkeypatch, mode, execution, expected):
    binary = Path(sys.executable).resolve()
    tool = Tool(
        path=str(binary), sha256="sha256:" + hashlib.sha256(binary.read_bytes()).hexdigest()
    )

    def capture(args, cwd, home, timeout, **kwargs):
        if "-version" in args:
            assert kwargs.get("merge_stderr") is True
            return (
                "completed",
                0,
                b"invalid" if execution == "version" else b"Nuclei Engine Version: v3.11.1\n",
            )
        assert "-code" not in args and "-headless" not in args and "-fuzz" not in args
        assert "-ni" in args and "-duc" in args and "-dr" in args and "-no-httpx" in args
        target = args[args.index("-u") + 1]
        assert target.startswith("http://127.0.0.1:")
        if execution == "timeout":
            return "timeout", -9, b""
        if execution == "no-http":
            return "completed", 0, b""
        with urlopen(target + "/health", timeout=2) as r:  # noqa: S310 — loopback criado pelo teste
            assert r.status == 200
        if execution == "bad-exit":
            return "completed", 2, b""
        if execution == "unexpected":
            try:
                urlopen(target + "/not-authorized", timeout=2)  # noqa: S310 — loopback próprio
            except OSError:
                pass
        if execution == "invalid-json":
            return "completed", 0, b"{"
        data = fixture()
        data["matched-at"] = target + "/health"
        return "completed", 0, json.dumps(data).encode() if mode == "vulnerable" else b""

    monkeypatch.setattr(nuclei, "capture", capture)
    output = tmp_path / "reports"
    r = nuclei.run_lab(tool, output, mode)
    assert r.gate.status == expected
    assert (output / "report.json").exists()
    assert "Nuclei Engine Version" not in (output / "report.json").read_text()
    code = main(
        [
            "nuclei-lab",
            "--binary",
            str(binary),
            "--binary-sha256",
            tool.sha256,
            "--mode",
            mode,
            "--output",
            str(output),
        ]
    )
    assert code == {"pass": 0, "fail": 1, "incomplete": 3}[expected]


def test_external_targets_and_unknown_mode_rejected(tmp_path):
    with pytest.raises(SystemExit) as result:
        main(["nuclei-lab", "--target", "https://example.com"])
    assert result.value.code == 2
    with pytest.raises(ValueError):
        nuclei.run_lab(Tool(path="/none", sha256="sha256:" + "0" * 64), tmp_path, "arbitrary")
