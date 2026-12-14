"""Execução e agregação no mesmo run, sem autenticar artifacts externos."""

import hashlib
import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import ConfigDict, Field

from security_pipeline.adapters import VERSIONS
from security_pipeline.config import ASSETS, load_policy, read_json
from security_pipeline.execution import Toolchain
from security_pipeline.extras import execute_extra
from security_pipeline.models import Contract, Report, Scanner, Source
from security_pipeline.pipeline import SCANNERS, new_report, scan
from security_pipeline.policies import EXIT_CODES, evaluate
from security_pipeline.reporting import markdown, publish


def rules_digest(scanner: str) -> str:
    name = {
        "semgrep": "semgrep.yml",
        "sca": "trivy.yml",
        "gitleaks": "gitleaks.toml",
        "container": "trivy.yml",
        "iac": "trivy.yml",
    }[scanner]
    return "sha256:" + hashlib.sha256((ASSETS / name).read_bytes()).hexdigest()


class Inputs(Contract):
    model_config = ConfigDict(extra="forbid", strict=True, validate_by_name=True)
    language: Literal["auto", "python", "nodejs", "java", "dotnet"] = "auto"
    profile: Literal["default"] = "default"
    repo_path: str = Field(default=".", alias="repo-path")
    artifact_prefix: str = Field(default="security", alias="artifact-prefix")
    timeout: float = 120.0
    scanner: Literal["semgrep", "sca", "gitleaks", "container", "iac"] | None = None
    enabled: bool = True
    unsupported: bool = False
    container_scanning: bool = False
    iac_scanning: bool = False
    container_image: str = Field(default="", alias="container-image")

    def validate_bounds(self) -> None:
        if (
            self.unsupported
            or not 0 < self.timeout <= 300
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,48}", self.artifact_prefix)
        ):
            raise ValueError("invalid_inputs")
        path = Path(self.repo_path)
        if path.is_absolute() or ".." in path.parts or "\\" in self.repo_path:
            raise ValueError("invalid_repo_path")


def github_source(env: dict[str, str]) -> Source:
    source = Source(
        provider="github_actions",
        repository_id=env["GITHUB_REPOSITORY_ID"],
        repository=env["GITHUB_REPOSITORY"],
        commit_sha=env["GITHUB_SHA"],
        ref=env["GITHUB_REF"],
        run_id=env["GITHUB_RUN_ID"],
        run_attempt=int(env["GITHUB_RUN_ATTEMPT"]),
    )
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", source.repository or ""):
        raise ValueError("invalid_repository")
    return source


def resolve_consumer(root: Path, inputs: Inputs) -> Path:
    inputs.validate_bounds()
    resolved = (root / inputs.repo_path).resolve(strict=True)
    if not resolved.is_relative_to(root.resolve()) or not resolved.is_dir():
        raise ValueError("consumer_escape")
    return resolved


def run_scanner(
    root: Path,
    inputs: Inputs,
    scanner: Literal["semgrep", "sca", "gitleaks", "container", "iac"],
    tools: Toolchain,
    enabled: bool,
    source: Source,
) -> Report:
    consumer = resolve_consumer(root, inputs)
    if not enabled:
        report = new_report(load_policy(ASSETS / "default.yml"))
        report.requested_scanners = [name for name in SCANNERS if name != scanner]
        report.scanners = [
            Scanner(
                id=scanner,
                version=VERSIONS[scanner],
                required=True,
                status="skipped",
                duration_ms=0,
                findings_count=0,
                reason="required_scanner_disabled",
                engine="semgrep"
                if scanner == "semgrep"
                else "gitleaks"
                if scanner == "gitleaks"
                else "trivy",
                rules_digest=rules_digest(scanner),
            )
        ]
    elif scanner in ("container", "iac"):
        report = new_report(load_policy(ASSETS / "default.yml"))
        report.requested_scanners.append(scanner)
        scanner_result, findings = execute_extra(
            "container" if scanner == "container" else "iac",
            consumer,
            tools.sca,
            inputs.timeout,
            inputs.container_image,
        )
        report.scanners = [scanner_result]
        report.findings = findings
    else:
        report = scan(consumer, tools, inputs.timeout, scanner_ids=(scanner,))  # type: ignore[arg-type]
    report.source = source
    return report


def aggregate(
    directory: Path,
    expected_source: Source,
    job_results: dict[str, str],
    extras: tuple[str, ...] = (),
) -> Report:
    policy = load_policy(ASSETS / "default.yml")
    result = new_report(policy)
    result.source = expected_source
    if not set(extras).issubset({"container", "iac"}) or len(set(extras)) != len(extras):
        raise ValueError("invalid_extra_capabilities")
    result.requested_scanners.extend(extras)
    errors: list[str] = []
    for scanner in (*SCANNERS, *extras):
        path = directory / scanner / "report.json"
        try:
            if path.is_symlink() or path.parent.is_symlink():
                raise ValueError("artifact_link")
            imported = Report.model_validate(read_json(path))
            if (
                imported.source != expected_source
                or imported.policy != result.policy
                or imported.fingerprint_strategy_version != result.fingerprint_strategy_version
                or len(imported.scanners) != 1
                or imported.scanners[0].id != scanner
                or not imported.scanners[0].required
                or imported.scanners[0].version != VERSIONS[scanner]
                or imported.scanners[0].engine
                != (scanner if scanner in ("semgrep", "gitleaks") else "trivy")
                or any(f.scanner_id != scanner for f in imported.findings)
                or (
                    imported.scanners[0].status == "completed"
                    and not imported.scanners[0].binary_digest
                )
                or imported.scanners[0].rules_digest != rules_digest(scanner)
            ):
                raise ValueError("artifact_identity_mismatch")
            result.scanners.extend(imported.scanners)
            result.findings.extend(imported.findings)
            if scanner not in imported.requested_scanners:
                result.requested_scanners.remove(scanner)
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            errors.append("artifact_missing_or_invalid:" + scanner)
        if job_results.get(scanner) != "success":
            errors.append("producer_not_successful:" + scanner)
    result.gate = evaluate(result, policy, datetime.now(UTC))
    if errors:
        result.gate.status = "incomplete"
        result.gate.reasons = errors
    return result


def main() -> int:
    # Apenas valores de contexto/inputs tipados; nenhum valor entra em shell.
    output = Path(os.environ["SECFORGE_OUTPUT"])
    source = github_source(dict(os.environ))
    try:
        inputs = Inputs.model_validate(json.loads(os.environ["SECFORGE_INPUTS"]))
        inputs.validate_bounds()
        if os.environ["SECFORGE_MODE"] == "aggregate":
            report = aggregate(
                Path(os.environ["SECFORGE_ARTIFACTS"]),
                source,
                json.loads(os.environ["SECFORGE_JOB_RESULTS"]),
                tuple(
                    name
                    for name, enabled in (
                        ("container", inputs.container_scanning),
                        ("iac", inputs.iac_scanning),
                    )
                    if enabled
                ),
            )
            code = EXIT_CODES[report.gate.status]
        else:
            scanner = os.environ["SECFORGE_SCANNER"]
            if scanner not in (*SCANNERS, "container", "iac"):
                raise ValueError("unsupported_scanner")
            enabled = os.environ["SECFORGE_ENABLED"]
            if enabled not in {"true", "false"}:
                raise ValueError("invalid_boolean")
            report = run_scanner(
                Path(os.environ["SECFORGE_CONSUMER"]),
                inputs,
                scanner,  # type: ignore[arg-type]
                Toolchain.model_validate(read_json(Path(os.environ["SECFORGE_TOOLCHAIN"]))),
                enabled == "true",
                source,
            )
            code = (
                0 if len(report.scanners) == 1 and report.scanners[0].status == "completed" else 3
            )
        publish(report, output)
        summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary:
            with Path(summary).open("a", encoding="utf-8") as stream:
                stream.write(markdown(report))
        return code
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        report = new_report(load_policy(ASSETS / "default.yml"))
        report.source = source
        report.gate.status = "error"
        report.gate.reasons = ["invalid_workflow_input_or_execution"]
        publish(report, output)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
