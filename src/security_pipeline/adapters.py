"""Adaptadores de saídas reais; nenhum texto livre do scanner é publicado."""

import hashlib
import json
import re
from collections import Counter
from pathlib import PurePosixPath
from typing import Any, Literal

from security_pipeline.models import Finding, Location, Severity

ScannerId = Literal["semgrep", "sca", "gitleaks"]
VERSIONS = {
    "semgrep": "1.145.0",
    "sca": "0.77.0",
    "gitleaks": "8.30.0",
    "container": "0.77.0",
    "iac": "0.77.0",
}


def identifier(value: Any) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.:/@+-]{1,200}", value):
        raise ValueError("invalid_identifier")
    return value


def relative_path(value: Any) -> str:
    if not isinstance(value, str) or "\\" in value:
        raise ValueError("invalid_path")
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError("invalid_path")
    return Location(path=str(path)).path


def severity(value: Any) -> Severity:
    mapped = {"ERROR": "high", "WARNING": "medium", "INFO": "info"}.get(value, str(value).lower())
    if mapped in {"critical", "high", "medium", "low", "info", "unknown"}:
        return mapped  # type: ignore[return-value]
    return "unknown"


def fingerprint(parts: list[Any]) -> str:
    return "sha256:" + hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()


def parse(scanner: ScannerId, data: Any) -> list[Finding]:
    findings: list[Finding] = []
    identities: Counter[str] = Counter()
    seen: set[tuple[Any, ...]] = set()
    if scanner == "semgrep":
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise ValueError("invalid_semgrep")
        if data.get("errors") != [] or data.get("version") != VERSIONS[scanner]:
            raise ValueError("semgrep_incomplete")
        if not data.get("paths", {}).get("scanned"):
            raise ValueError("no_supported_targets")
        for item in sorted(
            data["results"],
            key=lambda x: (x["path"], x["check_id"], x["start"]["line"], x["start"].get("col", 0)),
        ):
            path = relative_path(item["path"])
            rule = identifier(item["check_id"])
            extra = item["extra"]
            # A identidade semântica fica apenas no digest; nunca persistimos código.
            identity = extra.get("metavars") or extra.get("lines")
            if not identity:
                raise ValueError("missing_semantic_identity")
            location_key = (rule, path, item["start"]["line"], item["start"].get("col", 0))
            if location_key in seen:
                continue
            seen.add(location_key)
            semantic = fingerprint([scanner, rule, path, identity])
            ordinal = identities[semantic]
            identities[semantic] += 1
            findings.append(
                Finding(
                    fingerprint=fingerprint([semantic, ordinal]),
                    scanner_id=scanner,
                    category="sast",
                    rule_id=rule,
                    title="Ocorrência SAST; revisar regra central",
                    severity=severity(extra["severity"]),
                    cwe=[],
                    cve=[],
                    location=Location(path=path, line=item["start"]["line"]),
                    remediation="Revisar a ocorrência conforme a regra central.",
                    confidence="unknown",
                )
            )
    elif scanner == "gitleaks":
        if not isinstance(data, list):
            raise ValueError("invalid_gitleaks")
        for item in sorted(
            data, key=lambda x: (x["File"], x["RuleID"], x["StartLine"], x.get("StartColumn", 0))
        ):
            rule = identifier(item["RuleID"])
            path = relative_path(item["File"])
            for field in ("Secret", "Match"):
                sensitive = item.get(field)
                if (
                    isinstance(sensitive, str)
                    and sensitive
                    and sensitive != "REDACTED"
                    and (sensitive in rule or sensitive in path)
                ):
                    raise ValueError("sensitive_metadata")
            location_key = (rule, path, item["StartLine"], item.get("StartColumn", 0))
            if location_key in seen:
                continue
            seen.add(location_key)
            semantic = fingerprint([scanner, rule, path])
            ordinal = identities[semantic]
            identities[semantic] += 1
            # Sem valor ou hash de segredo; ordinal preserva ocorrências distintas.
            findings.append(
                Finding(
                    fingerprint=fingerprint([scanner, rule, path, ordinal]),
                    scanner_id=scanner,
                    category="secret",
                    rule_id=rule,
                    title="Segredo detectado; conteúdo omitido",
                    severity="high",
                    cwe=[],
                    cve=[],
                    location=Location(path=path, line=item["StartLine"]),
                    remediation="Revogar e substituir o segredo; revisar o histórico.",
                    confidence="high",
                )
            )
    else:
        if not isinstance(data, dict) or data.get("SchemaVersion") != 2:
            raise ValueError("invalid_trivy")
        if (
            not isinstance(data.get("Results"), list)
            or not data["Results"]
            or "ArtifactName" not in data
            or data.get("Trivy", {}).get("Version") != VERSIONS[scanner]
        ):
            raise ValueError("invalid_trivy")
        for result in data.get("Results", []):
            path = relative_path(result["Target"])
            if result.get("Misconfigurations") or result.get("Secrets"):
                raise ValueError("unexpected_trivy_capability")
            for item in result.get("Vulnerabilities") or []:
                rule = identifier(item["VulnerabilityID"])
                package = identifier(item["PkgName"])
                version = identifier(item["InstalledVersion"])
                findings.append(
                    Finding(
                        fingerprint=fingerprint([scanner, rule, path, package, version]),
                        scanner_id=scanner,
                        category="sca",
                        rule_id=rule,
                        title="Vulnerabilidade em dependência; consultar advisory",
                        severity=severity(item["Severity"]),
                        cwe=[],
                        cve=[rule] if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", rule) else [],
                        location=Location(path=path),
                        remediation="Atualizar a dependência conforme o advisory.",
                        confidence="unknown",
                    )
                )
    # Apenas identidades compatíveis da mesma ferramenta são deduplicadas.
    return sorted({f.fingerprint: f for f in findings}.values(), key=lambda f: f.fingerprint)
