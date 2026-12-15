import json
from pathlib import Path

import pytest
from jsonschema import Draft4Validator, FormatChecker

from security_pipeline.cli import main
from security_pipeline.models import Report
from security_pipeline.sarif import FINGERPRINT_KEY, to_sarif

ROOT = Path(__file__).parents[1]
SCHEMA = ROOT / "schemas/vendor/sarif-2.1.0/sarif-schema-2.1.0.json"
EVIDENCE = ROOT / "docs/evidence"


def load(name):
    return Report.model_validate(json.loads((EVIDENCE / name).read_text()))


def validate(document):
    schema = json.loads(SCHEMA.read_text())
    Draft4Validator(schema, format_checker=FormatChecker()).validate(document)


@pytest.mark.parametrize(
    "name", ["m2-failure.json", "m2-incomplete.json", "m3-container.json", "m3-iac-safe.json"]
)
def test_real_reports_validate_official_schema(name):
    report = load(name)
    document = to_sarif(report)
    validate(document)
    results = document["runs"][0]["results"]
    assert len(results) == len(report.findings)
    fingerprints = {r["partialFingerprints"][FINGERPRINT_KEY] for r in results}
    assert fingerprints == {f.fingerprint for f in report.findings}


def test_empty_results_never_mean_approval():
    report = load("m2-incomplete.json")
    run = to_sarif(report)["runs"][0]
    invocation = run["invocations"][0]
    assert invocation["executionSuccessful"] is False
    assert invocation["properties"]["gateStatus"] == "incomplete"
    assert invocation["properties"]["approval"] is False
    assert invocation["toolExecutionNotifications"]


def test_levels_and_output_are_deterministic():
    report = load("m3-container.json")
    first, second = to_sarif(report), to_sarif(report)
    assert first == second
    expected = {"critical": "error", "high": "error", "medium": "warning", "unknown": "warning"}
    for result in first["runs"][0]["results"]:
        severity = result["properties"]["severity"]
        assert result["level"] == expected.get(severity, "note")
    rule_ids = [r["id"] for r in first["runs"][0]["tool"]["driver"]["rules"]]
    assert len(rule_ids) == len(set(rule_ids))


def test_paths_are_relative_and_encoded():
    report = load("m3-container.json")
    report.findings[0].location.path = "dir with space/a#b.txt"
    uri = to_sarif(report)["runs"][0]["results"]
    encoded = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in uri}
    assert "dir%20with%20space/a%23b.txt" in encoded
    for r in uri:
        assert not r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].startswith("/")


def test_cli_exports_and_rejects_invalid(tmp_path, capsys):
    output = tmp_path / "out" / "report.sarif"
    source = str(EVIDENCE / "m2-failure.json")
    assert main(["sarif", "--input", source, "--output", str(output)]) == 0
    validate(json.loads(output.read_text()))
    assert '"scope": "findings_only"' in capsys.readouterr().out
    bad = tmp_path / "bad.json"
    bad.write_text("{}")
    assert main(["sarif", "--input", str(bad), "--output", str(tmp_path / "x.sarif")]) == 2
    assert not (tmp_path / "x.sarif").exists()


def test_remediation_becomes_rule_help():
    report = load("m3-container.json")
    report.findings[0].remediation = "Atualize o pacote afetado"
    rules = to_sarif(report)["runs"][0]["tool"]["driver"]["rules"]
    assert any(r.get("help", {}).get("text") == "Atualize o pacote afetado" for r in rules)
