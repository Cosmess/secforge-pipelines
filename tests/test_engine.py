"""Critérios do M1 com saídas reais sanitizadas e falhas controladas em testes."""

import copy
import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

from security_pipeline import pipeline
from security_pipeline.adapters import VERSIONS, identifier, parse, relative_path, severity
from security_pipeline.cli import main
from security_pipeline.config import ASSETS, load_policy, policy_reference, read_json
from security_pipeline.execution import (
    Tool,
    Toolchain,
    capture,
    check_version,
    command,
    verify_tool,
)
from security_pipeline.models import PolicyException, Scanner
from security_pipeline.pipeline import SCANNERS, new_report, normalize, snapshot
from security_pipeline.policies import evaluate
from security_pipeline.reporting import markdown, publish

FIXTURES = Path(__file__).parent / "fixtures/scanners"
NOW = datetime(2026, 12, 14, tzinfo=UTC)


def fixture(scanner):
    return json.loads((FIXTURES / f"{scanner}.json").read_text())


def complete_report(findings=()):
    policy = load_policy(ASSETS / "default.yml")
    report = new_report(policy)
    report.findings = list(findings)
    report.scanners = [
        Scanner(
            id=s,
            version=VERSIONS[s],
            required=True,
            status="completed",
            duration_ms=0,
            findings_count=sum(f.scanner_id == s for f in findings),
        )
        for s in SCANNERS
    ]
    return report, policy


@pytest.mark.parametrize("scanner", SCANNERS)
def test_real_scanner_contract(scanner):
    findings = parse(scanner, fixture(scanner))
    assert findings
    report, policy = complete_report(findings)
    assert evaluate(report, policy, NOW).status == "fail"
    output = report.model_dump_json() + markdown(report)
    assert "REDACTED" not in output
    assert "Match" not in output


def test_clean_complete_passes_and_received_gate_is_ignored():
    report, policy = complete_report()
    report.gate.status = "fail"
    assert evaluate(report, policy, NOW).status == "pass"


@pytest.mark.parametrize("status", ["failed", "timeout", "skipped", "not_applicable"])
def test_required_scanner_never_false_pass(status):
    report, policy = complete_report()
    report.scanners[0].status = status
    assert evaluate(report, policy, NOW).status == "incomplete"
    report.scanners.clear()
    assert evaluate(report, policy, NOW).status == "incomplete"


@pytest.mark.parametrize(
    "corruption", ["policy", "duplicate_scanner", "count", "unknown_scanner", "duplicate_finding"]
)
def test_report_tampering(corruption):
    report, policy = complete_report(parse("semgrep", fixture("semgrep")))
    if corruption == "policy":
        report.policy.digest = "sha256:" + "0" * 64
    elif corruption == "duplicate_scanner":
        report.scanners.append(report.scanners[0])
    elif corruption == "count":
        report.scanners[0].findings_count = 0
    elif corruption == "unknown_scanner":
        report.findings[0].scanner_id = "unknown"
    else:
        report.findings.append(report.findings[0])
    assert evaluate(report, policy, NOW).status == "error"


@pytest.mark.parametrize(
    "expires,policy_id,expected",
    [
        ("2027-01-01T00:00:00Z", "default", "pass"),
        ("2026-12-14T00:00:00Z", "default", "fail"),
        ("2027-01-01T00:00:00Z", "other", "fail"),
    ],
)
def test_precise_approved_exceptions_and_expiry(expires, policy_id, expected):
    report, policy = complete_report(parse("semgrep", fixture("semgrep")))
    policy.exceptions = [
        PolicyException(
            id="EX-1",
            fingerprint=report.findings[0].fingerprint,
            justification="Risco revisado",
            owner="AppSec",
            approved_by="Revisor",
            approval_reference="PR-1",
            expires_at=expires,
            ticket="SEC-1",
            policy_id=policy_id,
        )
    ]
    report.policy = policy_reference(policy)
    result = evaluate(report, policy, NOW)
    assert result.status == expected
    assert result.exceptions_applied == (["EX-1"] if expected == "pass" else [])
    with pytest.raises(ValueError):
        evaluate(report, policy, NOW.replace(tzinfo=None))


def test_secret_blocks_even_below_general_threshold():
    report, policy = complete_report(parse("gitleaks", fixture("gitleaks")))
    policy.thresholds.high = 100
    report.policy = policy_reference(policy)
    assert evaluate(report, policy, NOW).reasons == ["secret_detected"]


def test_deduplication_and_stability_after_line_shift():
    data = fixture("semgrep")
    original = parse("semgrep", data)
    data["results"][0]["start"]["line"] += 100
    assert parse("semgrep", data)[0].fingerprint == original[0].fingerprint
    data["results"].append(copy.deepcopy(data["results"][0]))
    assert len(parse("semgrep", data)) == len(original)
    secrets = fixture("gitleaks")
    secrets[0]["Secret"] = "SENTINEL_NEVER_PUBLISH"  # noqa: S105 — dado sintético
    secrets[0]["Match"] = "SENTINEL_NEVER_PUBLISH"
    findings = parse("gitleaks", secrets)
    assert "SENTINEL" not in findings[0].model_dump_json()
    secrets[0]["Secret"] = "changed"  # noqa: S105 — dado sintético
    assert parse("gitleaks", secrets)[0].fingerprint == findings[0].fingerprint
    secrets.append(copy.deepcopy(secrets[0]))
    assert len(parse("gitleaks", secrets)) == 1
    secrets[1]["StartLine"] += 1
    assert len(parse("gitleaks", secrets)) == 2


@pytest.mark.parametrize(
    "scanner,value",
    [(s, None) for s in SCANNERS]
    + [
        ("semgrep", {"results": [], "version": "1.145.0", "errors": [{"error": "partial"}]}),
        ("semgrep", {"results": [], "version": "1.145.0", "errors": [], "paths": {"scanned": []}}),
        ("sca", {"SchemaVersion": 2}),
    ],
)
def test_invalid_scanner_results_fail_closed(scanner, value):
    with pytest.raises((ValueError, TypeError)):
        parse(scanner, value)


def test_missing_semantic_identity_and_unexpected_capability():
    data = fixture("semgrep")
    data["results"][0]["extra"].pop("lines", None)
    data["results"][0]["extra"].pop("metavars", None)
    with pytest.raises(ValueError):
        parse("semgrep", data)
    data = fixture("sca")
    data["Results"][0]["Secrets"] = [{"RuleID": "bad"}]
    with pytest.raises(ValueError):
        parse("sca", data)


@pytest.mark.parametrize("value", ["../outside", "/etc/passwd", "C:\\outside", None])
def test_paths_cannot_escape(value):
    with pytest.raises(ValueError):
        relative_path(value)


@pytest.mark.parametrize("value", [None, "bad value", "<script>"])
def test_identifiers_are_allowlisted(value):
    with pytest.raises(ValueError):
        identifier(value)


@pytest.mark.parametrize(
    "value,expected", [("ERROR", "high"), ("CRITICAL", "critical"), ("not-defined", "unknown")]
)
def test_severity_mapping(value, expected):
    assert severity(value) == expected


@pytest.mark.parametrize(
    "payload",
    [
        "id: default\nid: other",
        "!!python/object/apply:os.system ['false']",
        "a: &a [1]\nb: *a",
        "",
        "x: " + "[" * 25 + "0" + "]" * 25,
    ],
)
def test_yaml_rejects_unsafe_or_ambiguous_input(tmp_path, payload):
    path = tmp_path / "policy.yml"
    path.write_text(payload)
    assert main(["validate-policy", "--policy", str(path)]) == 2


def test_policy_cannot_disable_required_controls_or_add_baseline(tmp_path):
    data = load_policy(ASSETS / "default.yml").model_dump(mode="json")
    for changes in [
        dict(required_scanners=["semgrep"]),
        dict(required_scanners=["semgrep"] * 3),
        dict(baseline="forged"),
        dict(exceptions=[{"fingerprint": "*"}]),
    ]:
        path = tmp_path / "policy.json"
        path.write_text(json.dumps(data | changes))
        assert main(["validate-policy", "--input", str(path)]) == 2


def test_duplicate_json_key(tmp_path):
    path = tmp_path / "duplicate.json"
    path.write_text('{"status":"pass","status":"fail"}')
    with pytest.raises(ValueError):
        read_json(path)


@pytest.mark.parametrize("scenario,expected", [("clean", 0), ("high", 1), ("tampered", 2)])
def test_gate_cli_exit_codes(tmp_path, scenario, expected):
    findings = parse("semgrep", fixture("semgrep")) if scenario == "high" else []
    report, _ = complete_report(findings)
    if scenario == "tampered":
        report.policy.digest = "sha256:" + "0" * 64
    publish(report, tmp_path)
    assert (
        main(
            [
                "gate",
                "--report",
                str(tmp_path / "report.json"),
                "--output",
                str(tmp_path / "gated.json"),
            ]
        )
        == expected
    )


def test_packaged_policy_matches_visible_copy():
    assert load_policy(ASSETS / "default.yml") == load_policy(
        Path(__file__).parents[1] / "policies/default.yml"
    )


def test_reject_consumer_policy(tmp_path):
    source = tmp_path / "consumer"
    source.mkdir()
    tool = Tool(path="/bin/false", sha256="sha256:" + "0" * 64)
    chain = Toolchain(semgrep=tool, sca=tool, gitleaks=tool)
    with pytest.raises(ValueError, match="consumer_policy_forbidden"):
        pipeline.scan(source, chain, policy_path=source / "policy.yml")


def test_fingerprints_preserve_distinct_occurrences_and_package_versions():
    data = fixture("semgrep")
    other = copy.deepcopy(data["results"][0])
    other["start"]["line"] += 10
    data["results"].append(other)
    assert len(parse("semgrep", data)) == 2
    sca = fixture("sca")
    first = parse("sca", sca)[0].fingerprint
    for result in sca["Results"]:
        for finding in result["Vulnerabilities"]:
            finding["InstalledVersion"] = "0.0.1"
    assert first not in {f.fingerprint for f in parse("sca", sca)}


def test_hidden_files_are_scanned(tmp_path):
    source = tmp_path / "repo"
    source.mkdir()
    (source / ".env").write_text("TEST_MODE=1")
    destination = tmp_path / "snapshot"
    snapshot(source, destination)
    assert (destination / ".env").read_text() == "TEST_MODE=1"


def test_secret_cannot_escape_via_metadata():
    data = fixture("gitleaks")
    data[0]["Secret"] = "sentinel-metadata"  # noqa: S105 — dado sintético
    data[0]["File"] = "sentinel-metadata.txt"
    with pytest.raises(ValueError, match="sensitive_metadata"):
        parse("gitleaks", data)


@pytest.mark.parametrize("name", ["m1-fail.json", "m1-pass.json", "m1-incomplete.json"])
def test_real_end_to_end_evidence_validates(name):
    from jsonschema import Draft202012Validator, FormatChecker

    from security_pipeline.models import Report

    root = Path(__file__).parents[1]
    data = read_json(root / "docs/evidence" / name)
    Report.model_validate(data)
    schema = read_json(root / "schemas/report.v1.schema.json")
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(data)


def test_snapshot_rejects_links_and_limits(tmp_path):
    source = tmp_path / "repo"
    source.mkdir()
    destination = tmp_path / "snapshot"
    destination.mkdir()
    (source / "file.py").write_text("print(1)")
    (source / ".git").mkdir()
    (source / ".git" / "config").write_text("private")
    (source / ".semgrepignore").write_text("*")
    snapshot(source, destination)
    assert (destination / "file.py").read_text() == "print(1)"
    assert not (destination / ".git").exists()
    (source / "link").symlink_to(source / "file.py")
    with pytest.raises(ValueError):
        snapshot(source, destination)
    (source / "link").unlink()
    (source / "file.py").write_bytes(b"x" * (2 * 1024 * 1024 + 1))
    with pytest.raises(ValueError):
        snapshot(source, destination)


def test_runner_capture_limits_timeout_and_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_TOKEN", "never_inherit")
    code = "import os; print(os.getenv('SENTINEL_TOKEN', 'absent'))"
    status, exit_code, raw = capture([sys.executable, "-c", code], tmp_path, tmp_path, 2)
    assert (status, exit_code, raw.strip()) == ("completed", 0, b"absent")
    assert (
        capture([sys.executable, "-c", "import time; time.sleep(5)"], tmp_path, tmp_path, 0.1)[0]
        == "timeout"
    )
    import security_pipeline.execution as execution

    monkeypatch.setattr(execution, "MAX_RAW_BYTES", 16)
    assert capture([sys.executable, "-c", "print('x'*100)"], tmp_path, tmp_path, 2)[0] == "failed"
    with pytest.raises(ValueError):
        capture([sys.executable], tmp_path, tmp_path, 301)


def test_tool_integrity_and_commands(tmp_path):
    binary = Path(sys.executable).resolve()
    tool = Tool(
        path=str(binary), sha256="sha256:" + hashlib.sha256(binary.read_bytes()).hexdigest()
    )
    assert verify_tool(tool, tmp_path) == binary
    with pytest.raises(ValueError):
        verify_tool(tool, binary.parent)
    tool.sha256 = "sha256:" + "0" * 64
    with pytest.raises(ValueError):
        verify_tool(tool, tmp_path)
    for scanner in SCANNERS:
        args = command(scanner, binary)
        assert args[0] == str(binary)
        assert ";" not in args
        assert check_version(scanner, VERSIONS[scanner].encode())
        assert not check_version(scanner, b"0.0.0")


def test_offline_import_does_not_authorize_pass(tmp_path):
    report = normalize(FIXTURES)
    assert report.gate.status == "incomplete"
    assert report.findings
    publish(report, tmp_path)
    assert (tmp_path / "report.md").exists()
    assert normalize(tmp_path).gate.status == "incomplete"
    assert (
        main(["normalize", "--input", str(FIXTURES), "--output", str(tmp_path / "normalized.json")])
        == 3
    )
    assert (
        main(
            [
                "report",
                "--input",
                str(tmp_path / "report.json"),
                "--output",
                str(tmp_path / "summary.md"),
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "gate",
                "--report",
                str(tmp_path / "report.json"),
                "--output",
                str(tmp_path / "gate.json"),
            ]
        )
        == 3
    )


@pytest.mark.parametrize(
    "mode,expected",
    [
        ("clean", "pass"),
        ("findings", "fail"),
        ("version", "incomplete"),
        ("exit", "incomplete"),
        ("timeout", "incomplete"),
        ("malformed", "incomplete"),
    ],
)
def test_orchestration_controlled_results(tmp_path, monkeypatch, mode, expected):
    # Substituição somente no teste unitário; nenhuma ferramenta fictícia no produto.
    source = tmp_path / "repo"
    source.mkdir()
    (source / "example.py").write_text("print(1)")
    tool = Tool(path=str(Path(sys.executable).resolve()), sha256="sha256:" + "0" * 64)
    chain = Toolchain(semgrep=tool, sca=tool, gitleaks=tool)
    monkeypatch.setattr(pipeline, "verify_tool", lambda tool, repo: Path(tool.path))
    calls = iter(s for s in SCANNERS for _ in range(2))

    def controlled(args, cwd, home, timeout):
        scanner = next(calls)
        if args[-1] in ("--version", "version"):
            if mode == "version":
                next(calls)
                return "completed", 0, b"wrong"
            return "completed", 0, VERSIONS[scanner].encode()
        if mode == "timeout":
            return "timeout", -9, b""
        if mode == "malformed":
            return "completed", 0, b"{"
        if mode == "exit":
            return "completed", 7, b""
        data = fixture(scanner)
        if mode == "clean":
            if scanner == "gitleaks":
                data = []
            elif scanner == "semgrep":
                data["results"] = []
            else:
                for result in data["Results"]:
                    result["Vulnerabilities"] = []
        return "completed", int(mode == "findings"), json.dumps(data).encode()

    monkeypatch.setattr(pipeline, "capture", controlled)
    result = pipeline.scan(source, chain)
    assert result.gate.status == expected
    chain_path = tmp_path / "toolchain.json"
    chain_path.write_text(chain.model_dump_json())
    if mode == "clean":
        calls = iter(s for s in SCANNERS for _ in range(2))
        assert (
            main(
                [
                    "scan",
                    "--repo",
                    str(source),
                    "--toolchain",
                    str(chain_path),
                    "--output",
                    str(tmp_path / "reports"),
                ]
            )
            == 0
        )
        assert (
            main(
                [
                    "scan",
                    "--repo",
                    str(source),
                    "--toolchain",
                    str(chain_path),
                    "--output",
                    str(source / "reports"),
                ]
            )
            == 2
        )
        assert (
            main(
                [
                    "scan",
                    "--repo",
                    str(source),
                    "--toolchain",
                    str(chain_path),
                    "--output",
                    str(tmp_path / "reports"),
                    "--timeout",
                    "0",
                ]
            )
            == 2
        )
