"""Parser com saída real do Conftest, falhas sem falso PASS e integração opcional real."""

import hashlib
import json
import os
import sys
from pathlib import Path

import pytest

from security_pipeline import kubernetes
from security_pipeline.cli import main
from security_pipeline.execution import Tool

ROOT = Path(__file__).parents[1]
REPO = ROOT / "tests/fixtures/kubernetes/repo"
MANIFESTS = ["k8s/cronjob.yaml", "k8s/pod-caps.yaml"]


def real():
    return json.loads((ROOT / "tests/fixtures/kubernetes/conftest-real.json").read_text())


def parse(data, code=1):
    return kubernetes.parse_findings(json.dumps(data).encode(), MANIFESTS, code)


def test_real_output_maps_catalog_and_paths():
    findings = parse(real())
    rules = {(f.rule_id, f.location.path) for f in findings}
    assert ("K8S-007", "k8s/pod-caps.yaml") in rules
    assert ("K8S-008", "k8s/cronjob.yaml") in rules
    assert len(findings) == 5
    assert all(f.category == "iac" and f.scanner_id == "conftest" for f in findings)
    assert not any("source/" in f.location.path for f in findings)
    assert parse(real()) == findings


def test_discover_ignores_non_kubernetes_yaml():
    assert kubernetes.discover(REPO) == MANIFESTS


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.pop(),
        lambda d: d.append(d[0]),
        lambda d: d[0].update(filename="source/../etc/passwd"),
        lambda d: d[0].update(filename="elsewhere.yaml"),
        lambda d: d[0].update(namespace="other"),
        lambda d: d[0].update(warnings=[{"msg": "x"}]),
        lambda d: d[0]["failures"][0]["metadata"].update(rule="K8S-999"),
        lambda d: d[0]["failures"][0]["metadata"].update(severity="low"),
        lambda d: d[0]["failures"][0].update(metadata=None),
        lambda d: d[0].update(successes="many"),
    ],
)
def test_tampered_output_rejected(mutate):
    data = real()
    mutate(data)
    with pytest.raises(ValueError):
        parse(data)


@pytest.mark.parametrize("raw", [b"{", b"null", b'{"a":1}'])
def test_invalid_json_rejected(raw):
    with pytest.raises(ValueError):
        kubernetes.parse_findings(raw, MANIFESTS, 1)


def test_exit_code_must_match_findings():
    with pytest.raises(ValueError):
        parse(real(), code=0)
    clean = [{"filename": f"source/{m}", "namespace": "main", "successes": 8} for m in MANIFESTS]
    assert parse(clean, code=0) == []
    with pytest.raises(ValueError):
        parse(clean, code=1)


def tool():
    binary = Path(sys.executable).resolve()
    return binary, Tool(
        path=str(binary), sha256="sha256:" + hashlib.sha256(binary.read_bytes()).hexdigest()
    )


@pytest.mark.parametrize(
    "execution,expected",
    [
        ("fail", "fail"),
        ("clean", "pass"),
        ("timeout", "incomplete"),
        ("version", "incomplete"),
        ("bad-exit", "incomplete"),
        ("invalid", "incomplete"),
    ],
)
def test_runner_and_cli(tmp_path, monkeypatch, execution, expected):
    binary, trusted = tool()
    seen = {}

    def capture(args, cwd, home, timeout, **kwargs):
        if "--version" in args:
            body = b"Conftest: 9.9.9\n" if execution == "version" else b"Conftest: 0.71.1\nOPA: 1\n"
            return "completed", 0, body
        seen["args"] = args
        assert not any(a in args for a in ("--update", "--data", "--no-fail"))
        assert Path(args[args.index("--policy") + 1]) == kubernetes.POLICY_DIR
        assert Path(cwd).name != "source"
        if execution == "timeout":
            return "timeout", -9, b""
        if execution == "bad-exit":
            return "completed", 2, b""
        if execution == "invalid":
            return "completed", 1, b"{"
        if execution == "clean":
            data = [
                {"filename": f"source/{m}", "namespace": "main", "successes": 8} for m in MANIFESTS
            ]
            return "completed", 0, json.dumps(data).encode()
        return "completed", 1, json.dumps(real()).encode()

    monkeypatch.setattr(kubernetes, "capture", capture)
    output = tmp_path / "reports"
    report = kubernetes.run_kubernetes(REPO, trusted, output)
    assert report.gate.status == expected
    assert report.scanners[0].reason != "conftest_incomplete" or expected == "incomplete"
    assert "source/" not in (output / "report.json").read_text()
    if expected != "incomplete" or execution != "version":
        assert [a for a in seen["args"] if a.startswith("source/")] == [
            f"source/{m}" for m in MANIFESTS
        ]
    command = [
        "kubernetes", "--repo", str(REPO), "--binary", str(binary),
        "--binary-sha256", trusted.sha256, "--output", str(output),
    ]  # fmt: skip
    assert main(command) == {"pass": 0, "fail": 1, "incomplete": 3}[expected]


def test_no_manifests_is_not_applicable_never_pass(tmp_path, monkeypatch):
    _, trusted = tool()
    consumer = tmp_path / "consumer"
    consumer.mkdir()
    (consumer / "values.yaml").write_text("a: 1\n")
    monkeypatch.setattr(
        kubernetes, "capture", lambda *a, **k: ("completed", 0, b"Conftest: 0.71.1\n")
    )
    report = kubernetes.run_kubernetes(consumer, trusted, tmp_path / "out")
    assert report.scanners[0].status == "not_applicable"
    assert report.gate.status == "incomplete"


def test_rejects_untrusted_inputs(tmp_path):
    _, trusted = tool()
    with pytest.raises(ValueError):
        kubernetes.run_kubernetes(REPO, trusted, REPO / "out")
    with pytest.raises(ValueError):
        kubernetes.run_kubernetes(REPO, trusted, tmp_path, timeout=0)
    bad = Tool(path=str(REPO / "k8s/cronjob.yaml"), sha256=trusted.sha256)
    assert kubernetes.run_kubernetes(REPO, bad, tmp_path / "bad").gate.status == "incomplete"


def test_symlink_in_consumer_fails_closed(tmp_path):
    _, trusted = tool()
    consumer = tmp_path / "consumer"
    consumer.mkdir()
    (consumer / "link.yaml").symlink_to("/etc/hosts")
    report = kubernetes.run_kubernetes(consumer, trusted, tmp_path / "out")
    assert report.scanners[0].status == "failed" and report.gate.status == "incomplete"


@pytest.mark.skipif("SECFORGE_CONFTEST" not in os.environ, reason="binário real não informado")
def test_real_conftest_end_to_end(tmp_path):
    binary = Path(os.environ["SECFORGE_CONFTEST"])
    digest = "sha256:" + hashlib.sha256(binary.read_bytes()).hexdigest()
    report = kubernetes.run_kubernetes(REPO, Tool(path=str(binary), sha256=digest), tmp_path)
    assert report.scanners[0].status == "completed"
    assert {f.rule_id for f in report.findings} >= {"K8S-004", "K8S-007", "K8S-008"}
    safe = ROOT / "examples/kubernetes/safe"
    assert (
        kubernetes.run_kubernetes(
            safe, Tool(path=str(binary), sha256=digest), tmp_path / "s"
        ).gate.status
        == "pass"
    )


@pytest.mark.parametrize("name,status,findings", [("safe", "pass", 0), ("negative", "fail", 7)])
def test_real_remote_evidence_validates_contract(name, status, findings):
    from jsonschema import Draft202012Validator, FormatChecker

    from security_pipeline.models import Report

    raw = (ROOT / f"docs/evidence/m4-kubernetes-{name}.json").read_bytes()
    report = Report.model_validate_json(raw)
    assert report.source.provider == "github_actions"
    assert report.gate.status == status and len(report.findings) == findings
    assert report.scanners[0].id == "conftest" and report.scanners[0].status == "completed"
    schema = json.loads((ROOT / "schemas/report.v1.schema.json").read_text())
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(json.loads(raw))
