"""Fronteiras de confiança, artifacts adulterados e execução incompleta."""

import json
from pathlib import Path

import pytest

from security_pipeline import github
from security_pipeline.adapters import VERSIONS
from security_pipeline.config import ASSETS, load_policy
from security_pipeline.execution import Tool, Toolchain
from security_pipeline.github import (
    Inputs,
    aggregate,
    github_source,
    resolve_consumer,
    rules_digest,
)
from security_pipeline.models import Scanner
from security_pipeline.pipeline import SCANNERS, new_report
from security_pipeline.reporting import publish

ENV = dict(
    GITHUB_REPOSITORY_ID="1496719144",
    GITHUB_REPOSITORY="Cosmess/secforge-pipelines",
    GITHUB_SHA="a" * 40,
    GITHUB_REF="refs/heads/main",
    GITHUB_RUN_ID="123",
    GITHUB_RUN_ATTEMPT="1",
)


def fragments(tmp_path):
    for scanner in SCANNERS:
        report = new_report(load_policy(ASSETS / "default.yml"))
        report.source = github_source(ENV)
        report.scanners = [
            Scanner(
                id=scanner,
                engine="trivy" if scanner == "sca" else scanner,
                version=VERSIONS[scanner],
                required=True,
                status="completed",
                findings_count=0,
                duration_ms=1,
                binary_digest="sha256:" + "0" * 64,
                rules_digest=rules_digest(scanner),
            )
        ]
        publish(report, tmp_path / scanner)


def test_complete_same_run_passes(tmp_path):
    fragments(tmp_path)
    assert (
        aggregate(tmp_path, github_source(ENV), dict.fromkeys(SCANNERS, "success")).gate.status
        == "pass"
    )


@pytest.mark.parametrize(
    "fault",
    [
        "missing",
        "truncated",
        "source",
        "policy",
        "rules",
        "version",
        "engine",
        "scanner",
        "duplicate",
        "symlink",
    ],
)
def test_untrusted_artifact_never_passes(tmp_path, fault):
    fragments(tmp_path)
    path = tmp_path / "semgrep/report.json"
    data = json.loads(path.read_text())
    if fault == "missing":
        path.unlink()
    elif fault == "truncated":
        path.write_text("{")
    elif fault == "symlink":
        other = tmp_path / "elsewhere.json"
        path.rename(other)
        path.symlink_to(other)
    else:
        if fault == "source":
            data["source"]["run_id"] = "124"
        if fault == "policy":
            data["policy"]["digest"] = "sha256:" + "1" * 64
        if fault == "rules":
            data["scanners"][0]["rules_digest"] = "sha256:" + "1" * 64
        if fault == "version":
            data["scanners"][0]["version"] = "0.0.0"
        if fault == "engine":
            data["scanners"][0]["engine"] = "trivy"
        if fault == "scanner":
            data["scanners"][0]["id"] = "sca"
        if fault == "duplicate":
            data["scanners"].append(data["scanners"][0])
        path.write_text(json.dumps(data))
    assert (
        aggregate(tmp_path, github_source(ENV), dict.fromkeys(SCANNERS, "success")).gate.status
        == "incomplete"
    )


@pytest.mark.parametrize("status", ["failure", "cancelled", "skipped", ""])
def test_job_failure_overrides_apparent_clean_report(tmp_path, status):
    fragments(tmp_path)
    jobs = dict.fromkeys(SCANNERS, "success")
    jobs["semgrep"] = status
    assert aggregate(tmp_path, github_source(ENV), jobs).gate.status == "incomplete"


@pytest.mark.parametrize(
    "settings",
    [
        dict(repo_path="../core"),
        dict(repo_path="/etc"),
        dict(repo_path="C:\\escape"),
        dict(artifact_prefix="bad/name"),
        dict(timeout=0.0),
        dict(timeout=301.0),
        dict(unsupported=True),
    ],
)
def test_inputs_rejected(tmp_path, settings):
    with pytest.raises(ValueError):
        resolve_consumer(tmp_path, Inputs(**settings))


def test_symlink_escape_and_invalid_repository(tmp_path):
    root = tmp_path / "consumer"
    root.mkdir()
    (root / "outside").symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(ValueError):
        resolve_consumer(root, Inputs(repo_path="outside"))
    with pytest.raises(ValueError):
        github_source(ENV | {"GITHUB_REPOSITORY": "invalid"})


def test_disabled_required_scanner_does_not_pass(tmp_path):
    tool = Tool(path="/bin/false", sha256="sha256:" + "0" * 64)
    tools = Toolchain(semgrep=tool, sca=tool, gitleaks=tool)
    report = github.run_scanner(tmp_path, Inputs(), "semgrep", tools, False, github_source(ENV))
    assert report.scanners[0].status == "skipped"
    assert "semgrep" not in report.requested_scanners
    fragments(tmp_path)
    publish(report, tmp_path / "semgrep")
    assert (
        aggregate(tmp_path, github_source(ENV), dict.fromkeys(SCANNERS, "success")).gate.status
        == "incomplete"
    )


@pytest.mark.parametrize(
    "mode,expected",
    [
        ("aggregate", 0),
        ("worker", 0),
        ("disabled", 3),
        ("invalid", 2),
        ("boolean", 2),
        ("scanner", 2),
    ],
)
def test_workflow_entrypoint(tmp_path, monkeypatch, mode, expected):
    fragments(tmp_path)
    for key, value in ENV.items():
        monkeypatch.setenv(key, value)
    env = dict(
        SECFORGE_OUTPUT=str(tmp_path / "output"),
        SECFORGE_INPUTS="{}",
        SECFORGE_MODE="aggregate" if mode == "aggregate" else "worker",
        SECFORGE_ARTIFACTS=str(tmp_path),
        SECFORGE_JOB_RESULTS=json.dumps(dict.fromkeys(SCANNERS, "success")),
        SECFORGE_SCANNER="semgrep",
        SECFORGE_ENABLED="true",
        SECFORGE_CONSUMER=str(tmp_path),
        SECFORGE_TOOLCHAIN=str(tmp_path / "toolchain.json"),
        GITHUB_STEP_SUMMARY=str(tmp_path / "summary.md"),
    )
    tool = dict(path="/bin/false", sha256="sha256:" + "0" * 64)
    Path(env["SECFORGE_TOOLCHAIN"]).write_text(json.dumps(dict.fromkeys(SCANNERS, tool)))
    if mode == "invalid":
        env["SECFORGE_INPUTS"] = '{"language":"unknown"}'
    if mode == "boolean":
        env["SECFORGE_ENABLED"] = "not-bool"
    if mode == "scanner":
        env["SECFORGE_SCANNER"] = "unknown"
    if mode == "disabled":
        env["SECFORGE_ENABLED"] = "false"
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    if mode == "worker":
        report = github.Report.model_validate_json((tmp_path / "semgrep/report.json").read_bytes())
        monkeypatch.setattr(github, "scan", lambda *args, **kwargs: report)
    assert github.main() == expected
    assert (tmp_path / "output/report.json").exists()
