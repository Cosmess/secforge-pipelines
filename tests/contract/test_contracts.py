"""Casos sintéticos válidos e mutações defensivas dos contratos v1."""

import copy
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker
from pydantic import ValidationError

from security_pipeline.models import Policy, Report

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("kind,model", [("report", Report), ("policy", Policy)])
def test_valid_fixture_and_schema_drift(kind, model):
    data = json.loads((ROOT / "tests/fixtures" / f"{kind}.v1.json").read_text())
    schema = json.loads((ROOT / "schemas" / f"{kind}.v1.schema.json").read_text())
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(data)
    assert model.model_validate(data).model_dump(mode="json") == data
    expected = model.model_json_schema()
    expected["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    assert schema == expected


@pytest.mark.parametrize(
    "path,value",
    [
        (("schema_version",), "2.0.0"),
        (("report_id",), "invalid"),
        (("generated_at",), "2026-12-14T10:00:00-03:00"),
        (("generated_at",), "2026-02-30T10:00:00Z"),
        (("policy", "digest"), "sha256:EXAMPLE"),
        (("source", "run_id"), 123),
        (("scanners", 0, "status"), "success"),
        (("scanners", 0, "duration_ms"), -1),
        (("findings", 0, "severity"), "HIGH"),
        (("findings", 0, "location", "path"), "../secret"),
        (("findings", 0, "location", "path"), "/etc/passwd"),
        (("findings", 0, "location", "path"), "src/../../secret"),
        (("findings", 0, "location", "path"), "C:\\secret"),
        (("findings", 0, "location", "line"), 0),
        (("findings", 0, "secret_value"), "synthetic"),
        (("gate", "status"), "approved"),
    ],
)
def test_invalid_report_rejected_by_both_validators(path, value):
    data = json.loads((ROOT / "tests/fixtures/report.v1.json").read_text())
    target = data
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    with pytest.raises(ValidationError):
        Report.model_validate(data)
    schema = json.loads((ROOT / "schemas/report.v1.schema.json").read_text())
    assert list(Draft202012Validator(schema, format_checker=FormatChecker()).iter_errors(data))


@pytest.mark.parametrize("field", ["schema_version", "scanners", "gate", "source"])
def test_missing_required_fields(field):
    data = json.loads((ROOT / "tests/fixtures/report.v1.json").read_text())
    del data[field]
    with pytest.raises(ValidationError):
        Report.model_validate(data)


@pytest.mark.parametrize("value", [-1, "0", True])
def test_invalid_threshold(value):
    data = json.loads((ROOT / "tests/fixtures/policy.v1.json").read_text())
    invalid = copy.deepcopy(data)
    invalid["thresholds"]["high"] = value
    with pytest.raises(ValidationError):
        Policy.model_validate(invalid)
