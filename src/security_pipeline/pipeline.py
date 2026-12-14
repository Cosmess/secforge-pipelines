"""Orquestração local sem executar código ou dependências do consumidor."""

import hashlib
import json
import os
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from security_pipeline.adapters import VERSIONS, ScannerId, parse
from security_pipeline.config import ASSETS, load_policy, policy_reference, read_json, unique_pairs
from security_pipeline.execution import Toolchain, capture, check_version, command, verify_tool
from security_pipeline.models import Gate, Location, Policy, Report, Scanner, Source
from security_pipeline.policies import evaluate

SCANNERS: tuple[ScannerId, ...] = ("semgrep", "sca", "gitleaks")
IGNORED = {".git", ".semgrepignore", ".gitleaksignore", ".trivyignore", ".gitignore"}


def new_report(policy: Policy) -> Report:
    return Report(
        schema_version="1.0.0",
        report_id=str(uuid4()),
        generated_at=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        fingerprint_strategy_version="1.0.0",
        source=Source(
            provider="local",
            repository_id=None,
            repository=None,
            commit_sha=None,
            ref=None,
            run_id=None,
            run_attempt=None,
        ),
        policy=policy_reference(policy),
        requested_scanners=list(SCANNERS),
        scanners=[],
        findings=[],
        gate=Gate(status="incomplete", reasons=["not_evaluated"], exceptions_applied=[]),
    )


def snapshot(repo: Path, destination: Path) -> None:
    files = 0
    total = 0
    for visited, source in enumerate(repo.rglob("*"), start=1):
        if visited > 20000:
            raise ValueError("repository_entry_limit")
        relative = source.relative_to(repo)
        if any(part in IGNORED for part in relative.parts):
            continue
        if source.is_symlink():
            raise ValueError("symlink_forbidden")
        if source.is_dir():
            continue
        if not source.is_file():
            raise ValueError("special_file_forbidden")
        Location(path=relative.as_posix())
        size = source.stat().st_size
        files += 1
        total += size
        if size > 2 * 1024 * 1024 or total > 32 * 1024 * 1024 or files > 10000:
            raise ValueError("repository_limit")
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(source, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(descriptor, "rb") as stream:
            data = stream.read(2 * 1024 * 1024 + 1)
        if len(data) != size or len(data) > 2 * 1024 * 1024:
            raise ValueError("snapshot_changed")
        target.write_bytes(data)
        if target.is_symlink():
            raise ValueError("snapshot_changed")


def scan(
    repo: Path,
    toolchain: Toolchain,
    timeout: float = 120,
    policy_path: Path = ASSETS / "default.yml",
    scanner_ids: tuple[ScannerId, ...] = SCANNERS,
    iac: bool = False,
    container_image: str | None = None,
) -> Report:
    repo = repo.resolve(strict=True)
    if not repo.is_dir():
        raise ValueError("invalid_repository")
    if policy_path.resolve().is_relative_to(repo):
        raise ValueError("consumer_policy_forbidden")
    policy = load_policy(policy_path)
    report = new_report(policy)
    with tempfile.TemporaryDirectory(prefix="secforge-") as temporary:
        root = Path(temporary)
        checkout = root / "source"
        checkout.mkdir()
        home = root / "home"
        home.mkdir()
        snapshot(repo, checkout)
        (checkout / ".semgrepignore").write_text("", encoding="utf-8")
        for scanner in scanner_ids:
            started = time.monotonic()
            status = "failed"
            findings = []
            try:
                executable = verify_tool(getattr(toolchain, scanner), repo)
                state, code, raw = capture(
                    [str(executable), "version" if scanner == "gitleaks" else "--version"],
                    checkout,
                    home,
                    min(timeout, 10),
                )
                if state != "completed" or code != 0 or not check_version(scanner, raw):
                    raise ValueError("scanner_version_mismatch")
                status, code, raw = capture(command(scanner, executable), checkout, home, timeout)
                if status == "completed":
                    if code not in (0, 1):
                        raise ValueError("scanner_execution_failed")
                    findings = parse(scanner, json.loads(raw, object_pairs_hook=unique_pairs))
                    if (code == 1) != bool(findings):
                        raise ValueError("scanner_exit_inconsistent")
            except (OSError, ValueError, KeyError, TypeError, RecursionError):
                status = "failed"
                findings = []
            report.findings.extend(findings)
            report.scanners.append(
                Scanner(
                    engine="trivy" if scanner == "sca" else scanner,
                    binary_digest=getattr(toolchain, scanner).sha256,
                    rules_digest="sha256:"
                    + hashlib.sha256(
                        (
                            ASSETS
                            / {
                                "semgrep": "semgrep.yml",
                                "sca": "trivy.yml",
                                "gitleaks": "gitleaks.toml",
                            }[scanner]
                        ).read_bytes()
                    ).hexdigest(),
                    id=scanner,
                    version=VERSIONS[scanner],
                    required=True,
                    status=status,  # type: ignore[arg-type]
                    duration_ms=int((time.monotonic() - started) * 1000),
                    findings_count=len(findings),
                    reason=None
                    if status == "completed"
                    else "scanner_unavailable_or_invalid_output",
                )
            )
            print(
                json.dumps(
                    {
                        "report_id": report.report_id,
                        "scanner": scanner,
                        "status": status,
                        "duration_ms": report.scanners[-1].duration_ms,
                    }
                ),
                file=sys.stderr,
            )
    if iac or container_image is not None:
        from security_pipeline.extras import execute_extra

        for capability, enabled in (("iac", iac), ("container", container_image is not None)):
            if enabled:
                scanner_result, extra_findings = execute_extra(
                    capability,  # type: ignore[arg-type]
                    repo,
                    toolchain.sca,
                    timeout,
                    container_image,
                )
                report.scanners.append(scanner_result)
                report.findings.extend(extra_findings)
                report.requested_scanners.append(capability)
    report.gate = evaluate(report, policy, datetime.now(UTC))
    return report


def normalize(directory: Path) -> Report:
    policy = load_policy(ASSETS / "default.yml")
    report = new_report(policy)
    for scanner in SCANNERS:
        try:
            findings = parse(scanner, read_json(directory / f"{scanner}.json"))
            status = "skipped"
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            findings = []
            status = "failed"
        report.findings.extend(findings)
        report.scanners.append(
            Scanner(
                id=scanner,
                version=VERSIONS[scanner],
                required=True,
                # Importação não atesta execução; nunca transforma artifacts em aprovação.
                status=status,  # type: ignore[arg-type]
                duration_ms=0,
                findings_count=len(findings),
                reason="offline_import_not_execution_evidence",
            )
        )
    report.gate = evaluate(report, policy, datetime.now(UTC))
    return report
