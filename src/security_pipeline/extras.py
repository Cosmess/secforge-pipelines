"""Trivy image/config: análise estática sem Docker socket ou execução de imagem."""

import hashlib
import json
import re
import tempfile
import time
from pathlib import Path
from typing import Any, Literal

from security_pipeline.adapters import fingerprint, identifier, relative_path, severity
from security_pipeline.config import ASSETS, unique_pairs
from security_pipeline.execution import Tool, capture, check_version, verify_tool
from security_pipeline.models import Finding, Location, Scanner
from security_pipeline.pipeline import snapshot

Capability = Literal["container", "iac"]


def parse_extra(
    capability: Capability, data: Any, image_digest: str | None = None
) -> list[Finding]:
    if (
        not isinstance(data, dict)
        or data.get("SchemaVersion") != 2
        or data.get("Trivy", {}).get("Version") != "0.77.0"
        or not isinstance(data.get("Results"), list)
        or not data["Results"]
    ):
        raise ValueError("invalid_trivy_output")
    findings = []
    for result in data["Results"]:
        path = relative_path(result["Target"]) if capability == "iac" else "image/packages"
        if capability == "iac":
            summary = result.get("MisconfSummary")
            if not isinstance(summary, dict):
                raise ValueError("missing_check_summary")
            successes, failures = summary.get("Successes"), summary.get("Failures")
            if (
                type(successes) is not int
                or type(failures) is not int
                or successes < 0
                or failures < 0
                or successes + failures == 0
            ):
                raise ValueError("invalid_check_summary")
            items = result.get("Misconfigurations") or []
            if sum(item.get("Status") == "FAIL" for item in items) != failures:
                raise ValueError("partial_check_output")
            for item in result.get("Misconfigurations") or []:
                if item["Status"] not in {"PASS", "FAIL"}:
                    raise ValueError("unknown_check_status")
                if item["Status"] != "FAIL":
                    continue
                rule = identifier(item["ID"])
                findings.append(
                    Finding(
                        fingerprint=fingerprint([capability, rule, path]),
                        scanner_id=capability,
                        category="iac",
                        rule_id=rule,
                        severity=severity(item["Severity"]),
                        title="Configuração insegura; consultar regra Trivy",
                        cwe=[],
                        cve=[],
                        location=Location(path=path),
                        remediation="Corrigir conforme a regra revisada.",
                        confidence="unknown",
                    )
                )
        else:
            if not image_digest or not re.fullmatch(r"sha256:[0-9a-f]{64}", image_digest):
                raise ValueError("image_digest_required")
            for item in result.get("Vulnerabilities") or []:
                rule = identifier(item["VulnerabilityID"])
                package = identifier(item["PkgName"])
                version = identifier(item["InstalledVersion"])
                findings.append(
                    Finding(
                        fingerprint=fingerprint([capability, image_digest, rule, package, version]),
                        scanner_id=capability,
                        category="container",
                        rule_id=rule,
                        severity=severity(item["Severity"]),
                        title="Vulnerabilidade na imagem analisada",
                        cwe=[],
                        cve=[rule] if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", rule) else [],
                        location=Location(path=path),
                        remediation="Atualizar a imagem por digest revisado.",
                        confidence="unknown",
                    )
                )
    return sorted({f.fingerprint: f for f in findings}.values(), key=lambda f: f.fingerprint)


def execute_extra(
    capability: Capability,
    repo: Path,
    tool: Tool,
    timeout: float = 120,
    image: str | None = None,
) -> tuple[Scanner, list[Finding]]:
    started = time.monotonic()
    status = "failed"
    findings: list[Finding] = []
    try:
        executable = verify_tool(tool, repo)
        with tempfile.TemporaryDirectory(prefix="secforge-extra-") as temporary:
            root = Path(temporary)
            home = root / "home"
            home.mkdir()
            state, code, raw = capture([str(executable), "--version"], root, home, min(timeout, 10))
            if state != "completed" or code != 0 or not check_version("sca", raw):
                raise ValueError("version_mismatch")
            if capability == "container":
                if not image or not image.startswith(("docker.io/library/", "ghcr.io/cosmess/")):
                    raise ValueError("registry_not_allowlisted")
                if not image or not re.fullmatch(
                    r"[a-z0-9][a-z0-9./_-]*@sha256:[0-9a-f]{64}", image
                ):
                    raise ValueError("immutable_image_required")
                digest = image.split("@", 1)[1]
                args = [
                    str(executable),
                    "image",
                    "--image-src=remote",
                    "--scanners=vuln",
                    "--offline-scan",
                    "--platform=linux/amd64",
                    "--max-image-size=500MB",
                    image,
                ]
            else:
                target = root / "source"
                target.mkdir()
                snapshot(repo, target)
                digest = None
                args = [
                    str(executable),
                    "config",
                    "--include-non-failures",
                    "--misconfig-scanners=dockerfile",
                    "--skip-check-update",
                    str(target),
                ]
            args[2:2] = [
                "--format=json",
                "--exit-code=1",
                "--disable-telemetry",
                "--config",
                str(ASSETS / "trivy.yml"),
                "--ignorefile",
                str(ASSETS / "empty.ignore"),
            ]
            status, code, raw = capture(
                args, root if capability == "container" else target, home, timeout
            )
            if status == "completed":
                if code not in (0, 1):
                    raise ValueError("scanner_failed")
                data = json.loads(raw, object_pairs_hook=unique_pairs)
                if capability == "iac":
                    for result in data.get("Results", []):
                        value = Path(result["Target"])
                        if value.is_absolute():
                            result["Target"] = value.relative_to(target).as_posix()
                findings = parse_extra(capability, data, digest)
                if (code == 1) != bool(findings):
                    raise ValueError("exit_inconsistent")
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        status, findings = "failed", []
    return Scanner(
        id=capability,
        engine="trivy",
        version="0.77.0",
        required=True,
        status=status,  # type: ignore[arg-type]
        duration_ms=int((time.monotonic() - started) * 1000),
        findings_count=len(findings),
        binary_digest=tool.sha256,
        image_digest=image.split("@", 1)[1]
        if capability == "container"
        and image
        and re.fullmatch(r"[a-z0-9][a-z0-9./_-]*@sha256:[0-9a-f]{64}", image)
        else None,
        rules_digest="sha256:" + hashlib.sha256((ASSETS / "trivy.yml").read_bytes()).hexdigest(),
        reason=None if status == "completed" else "extra_scanner_incomplete",
    ), findings
