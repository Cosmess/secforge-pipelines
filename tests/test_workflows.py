"""Contratos estáticos dos workflows e evidências remotas redigidas."""

import json
import re
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator, FormatChecker

from security_pipeline.models import Report

ROOT = Path(__file__).parents[1]


def test_actions_and_core_are_immutable():
    for path in (ROOT / ".github/workflows").glob("*.yml"):
        data = yaml.safe_load(path.read_text())
        assert "pull_request_target" not in path.read_text()
        assert data["permissions"] == {"contents": "read"}
        for job in data["jobs"].values():
            for step in job.get("steps", []):
                if "uses" in step:
                    assert re.fullmatch(r"[A-Za-z0-9_./-]+@[0-9a-f]{40}", step["uses"])
                if step.get("with", {}).get("repository") == "Cosmess/secforge-pipelines":
                    assert re.fullmatch(r"[0-9a-f]{40}", step["with"]["ref"])
                    assert step["with"]["persist-credentials"] is False
                assert "${{" not in step.get("run", "")


def test_aggregation_uses_producer_ids_and_runs_after_failure():
    pipeline = yaml.safe_load((ROOT / ".github/workflows/security-pipeline.yml").read_text())
    assert pipeline["jobs"]["gate"]["if"] == "${{ always() }}"
    assert set(pipeline["jobs"]["gate"]["needs"]) == {"sast", "sca", "secrets", "container", "iac"}
    gate = yaml.safe_load((ROOT / ".github/workflows/security-gate.yml").read_text())
    downloads = [
        s for s in gate["jobs"]["gate"]["steps"] if "download-artifact@" in s.get("uses", "")
    ]
    assert len(downloads) == 5
    for step in downloads:
        assert "artifact-ids" in step["with"]
        assert " != ''" in step["if"]
        assert not {"name", "pattern", "run-id", "github-token"}.intersection(step["with"])


@pytest.mark.parametrize("language", ["python", "nodejs", "java", "dotnet"])
def test_real_safe_workflow_evidence(language):
    raw = (ROOT / f"docs/evidence/m2-{language}.json").read_bytes()
    report = Report.model_validate_json(raw)
    assert report.source.provider == "github_actions"
    assert report.gate.status == "pass"
    assert len(report.scanners) == 3
    assert report.findings == []
    schema = json.loads((ROOT / "schemas/report.v1.schema.json").read_text())
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(json.loads(raw))


@pytest.mark.parametrize("name,status", [("failure", "fail"), ("incomplete", "incomplete")])
def test_real_negative_workflow_evidence(name, status):
    report = Report.model_validate_json((ROOT / f"docs/evidence/m2-{name}.json").read_bytes())
    assert report.source.provider == "github_actions"
    assert report.gate.status == status
    assert report.gate.reasons


def test_measurements_are_current():
    import importlib.util

    spec = importlib.util.spec_from_file_location("measure", ROOT / "scripts/measure_quality.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    current = json.dumps(module.measure(), indent=2, ensure_ascii=False) + "\n"
    assert (ROOT / "docs/evidence/m4-measurements.json").read_text() == current
    decisions = module.measure()["gate_decisions"]
    assert decisions["false_positive"] == 0 and decisions["incomplete_approved"] == 0
