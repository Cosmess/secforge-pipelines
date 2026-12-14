"""Contratos reais Trivy image/config e casos defensivos controlados."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from security_pipeline import extras, github
from security_pipeline.config import ASSETS, load_policy
from security_pipeline.execution import Tool, Toolchain
from security_pipeline.extras import execute_extra, parse_extra
from security_pipeline.models import Scanner
from security_pipeline.pipeline import SCANNERS, new_report
from security_pipeline.policies import evaluate
from security_pipeline.reporting import publish

ROOT = Path(__file__).parents[1]
IMAGE = (
    "docker.io/library/alpine@sha256:"
    "0f49f331d9212aff11b932863be4eb01cdf962969aa86dab7d1ee21ac6f5f52b"
)


def fixture(name):
    return json.loads((ROOT / f"tests/fixtures/extras/{name}.json").read_text())


def tool():
    return Tool(path="/trusted/trivy", sha256="sha256:" + "0" * 64)


def base_report():
    p = load_policy(ASSETS / "default.yml")
    r = new_report(p)
    r.scanners = [
        Scanner(
            id=s, version="test", required=True, status="completed", duration_ms=0, findings_count=0
        )
        for s in SCANNERS
    ]
    return r, p


@pytest.mark.parametrize(
    "name,category,expected",
    [("iac-safe", "iac", 0), ("iac-failure", "iac", 2), ("container", "container", 3)],
)
def test_real_fixtures_and_gate(name, category, expected):
    fs = parse_extra(category, fixture(name), IMAGE.split("@")[1])
    assert len(fs) == expected
    r, p = base_report()
    r.findings = fs
    r.scanners.append(
        Scanner(
            id=category,
            version="0.77.0",
            required=True,
            status="completed",
            duration_ms=0,
            findings_count=len(fs),
        )
    )
    assert evaluate(r, p, datetime.now(UTC)).status == ("pass" if not fs else "fail")
    assert all(f.category == category for f in fs)


@pytest.mark.parametrize(
    "value", [None, {}, {"SchemaVersion": 2, "Trivy": {"Version": "0.77.0"}, "Results": []}]
)
def test_invalid_extra_output(value):
    with pytest.raises(ValueError):
        parse_extra("iac", value)


def test_missing_check_summary_and_digest():
    d = fixture("iac-safe")
    del d["Results"][0]["MisconfSummary"]
    with pytest.raises(ValueError):
        parse_extra("iac", d)
    with pytest.raises(ValueError):
        parse_extra("container", fixture("container"))


@pytest.mark.parametrize("mode", ["empty", "partial", "unknown"])
def test_iac_checks_fail_closed(mode):
    d = fixture("iac-safe")
    if mode == "empty":
        d["Results"][0]["MisconfSummary"] = {"Successes": 0, "Failures": 0}
    elif mode == "partial":
        d["Results"][0]["MisconfSummary"]["Failures"] = 1
    else:
        d["Results"][0]["Misconfigurations"][0]["Status"] = "UNKNOWN"
    with pytest.raises(ValueError):
        parse_extra("iac", d)


@pytest.mark.parametrize("status", ["failed", "skipped", "timeout", "not_applicable"])
def test_requested_extra_is_mandatory(status):
    r, p = base_report()
    r.requested_scanners.append("iac")
    assert evaluate(r, p, datetime.now(UTC)).status == "incomplete"
    r.scanners.append(
        Scanner(
            id="iac",
            version="0.77.0",
            required=True,
            status=status,
            duration_ms=0,
            findings_count=0,
        )
    )
    assert evaluate(r, p, datetime.now(UTC)).status == "incomplete"


@pytest.mark.parametrize(
    "capability,mode",
    [
        (c, m)
        for c in ["iac", "container"]
        for m in ["good", "version", "exit", "malformed", "timeout", "inconsistent"]
    ],
)
def test_execution_mapping(tmp_path, monkeypatch, capability, mode):
    monkeypatch.setattr(extras, "verify_tool", lambda *args: Path("/trusted/trivy"))

    def capture(args, cwd, home, timeout):
        if "--version" in args:
            return "completed", 0, b"wrong" if mode == "version" else b"Version: 0.77.0"
        if capability == "iac":
            assert "--misconfig-scanners=dockerfile" in args
        if mode == "exit":
            return "completed", 2, b""
        if mode == "malformed":
            return "completed", 0, b"{"
        if mode == "timeout":
            return "timeout", -9, b""
        d = fixture("container" if capability == "container" else "iac-failure")
        return "completed", 0 if mode == "inconsistent" else 1, json.dumps(d).encode()

    monkeypatch.setattr(extras, "capture", capture)
    s, fs = execute_extra(capability, tmp_path, tool(), image=IMAGE)
    assert s.status == (
        "completed" if mode == "good" else "timeout" if mode == "timeout" else "failed"
    )
    assert bool(fs) == (mode == "good")


@pytest.mark.parametrize(
    "image", ["alpine:latest", "127.0.0.1/a@sha256:" + "0" * 64, "https://internal/a", None]
)
def test_untrusted_registry_and_mutable_image(tmp_path, monkeypatch, image):
    monkeypatch.setattr(extras, "verify_tool", lambda *args: Path("/trusted/trivy"))
    monkeypatch.setattr(extras, "capture", lambda *args: ("completed", 0, b"0.77.0"))
    s, fs = execute_extra("container", tmp_path, tool(), image=image)
    assert s.status == "failed" and not fs


def test_optional_artifact_is_expected_and_validated(tmp_path):
    from test_github import ENV, fragments

    fragments(tmp_path)
    source = github.github_source(ENV)
    assert (
        github.aggregate(
            tmp_path, source, dict.fromkeys((*SCANNERS, "iac"), "success"), ("iac",)
        ).gate.status
        == "incomplete"
    )
    r = new_report(load_policy(ASSETS / "default.yml"))
    r.source = source
    r.requested_scanners.append("iac")
    r.scanners = [
        Scanner(
            id="iac",
            version="0.77.0",
            engine="trivy",
            required=True,
            status="completed",
            duration_ms=0,
            findings_count=0,
            binary_digest="sha256:" + "0" * 64,
            rules_digest=github.rules_digest("iac"),
        )
    ]
    publish(r, tmp_path / "iac")
    assert (
        github.aggregate(
            tmp_path, source, dict.fromkeys((*SCANNERS, "iac"), "success"), ("iac",)
        ).gate.status
        == "pass"
    )
    with pytest.raises(ValueError):
        github.aggregate(tmp_path, source, {}, ("unknown",))


def test_extra_worker(tmp_path, monkeypatch):
    from test_github import ENV

    scanner = Scanner(
        id="iac",
        version="0.77.0",
        engine="trivy",
        required=True,
        status="completed",
        duration_ms=0,
        findings_count=0,
    )
    monkeypatch.setattr(github, "execute_extra", lambda *args: (scanner, []))
    tools = Toolchain(semgrep=tool(), sca=tool(), gitleaks=tool())
    r = github.run_scanner(tmp_path, github.Inputs(), "iac", tools, True, github.github_source(ENV))
    assert r.scanners[0].id == "iac" and "iac" in r.requested_scanners


def test_requested_capability_cannot_downgrade_required_flag():
    r, p = base_report()
    r.requested_scanners.append("iac")
    r.scanners.append(
        Scanner(
            id="iac",
            version="0.77.0",
            required=False,
            status="failed",
            duration_ms=0,
            findings_count=0,
        )
    )
    assert evaluate(r, p, datetime.now(UTC)).status == "incomplete"
