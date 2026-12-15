"""Exportação SARIF 2.1.0 a partir de relatório v1; SARIF não representa aprovação."""

from importlib.metadata import PackageNotFoundError, version
from typing import Any
from urllib.parse import quote

from security_pipeline.models import Finding, Report

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
FINGERPRINT_KEY = "secforgeFingerprint/v1"
LEVELS = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "unknown": "warning",
    "low": "note",
    "info": "note",
}


def tool_version() -> str:
    try:
        return version("secforge-pipelines")
    except PackageNotFoundError:  # pragma: no cover - ambiente sem metadados instalados
        return "0.0.0"


def rule_id(finding: Finding) -> str:
    return f"{finding.scanner_id}/{finding.rule_id}"


def build_rules(report: Report) -> list[dict[str, Any]]:
    rules: dict[str, dict[str, Any]] = {}
    for finding in sorted(report.findings, key=rule_id):
        identifier = rule_id(finding)
        if identifier in rules:
            continue
        rule: dict[str, Any] = {
            "id": identifier,
            "name": finding.rule_id,
            "shortDescription": {"text": finding.title},
            "defaultConfiguration": {"level": LEVELS[finding.severity]},
            "properties": {"category": finding.category, "scanner": finding.scanner_id},
        }
        if finding.remediation:
            rule["help"] = {"text": finding.remediation}
        rules[identifier] = rule
    return list(rules.values())


def build_result(finding: Finding) -> dict[str, Any]:
    physical: dict[str, Any] = {
        "artifactLocation": {
            "uri": quote(finding.location.path, safe="/"),
            "uriBaseId": "%SRCROOT%",
        }
    }
    if finding.location.line is not None:
        physical["region"] = {"startLine": finding.location.line}
    return {
        "ruleId": rule_id(finding),
        "level": LEVELS[finding.severity],
        "message": {"text": finding.title},
        "locations": [{"physicalLocation": physical}],
        "partialFingerprints": {FINGERPRINT_KEY: finding.fingerprint},
        "properties": {
            "severity": finding.severity,
            "category": finding.category,
            "confidence": finding.confidence,
            "cwe": finding.cwe,
            "cve": finding.cve,
        },
    }


def to_sarif(report: Report) -> dict[str, Any]:
    """Converte findings já redigidos; o estado do gate e a execução ficam explícitos."""
    incomplete = [s for s in report.scanners if s.status != "completed"]
    notifications = [
        {
            "level": "error" if scanner.required else "warning",
            "message": {"text": f"Scanner {scanner.id}: {scanner.status}"},
        }
        for scanner in incomplete
    ]
    invocation: dict[str, Any] = {
        "executionSuccessful": report.gate.status in {"pass", "fail"} and not incomplete,
        "toolExecutionNotifications": notifications,
        "properties": {
            "gateStatus": report.gate.status,
            "reportId": report.report_id,
            "approval": False,
        },
    }
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "secforge-pipelines",
                        "version": tool_version(),
                        "rules": build_rules(report),
                    }
                },
                "invocations": [invocation],
                "results": [
                    build_result(f) for f in sorted(report.findings, key=lambda f: f.fingerprint)
                ],
            }
        ],
    }
