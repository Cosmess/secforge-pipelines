"""Políticas Kubernetes centrais (Conftest/Rego) sobre manifests estáticos do consumidor."""

import hashlib
import json
import re
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

from security_pipeline.adapters import fingerprint
from security_pipeline.config import ASSETS, unique_pairs
from security_pipeline.execution import Tool, capture, verify_tool
from security_pipeline.models import Finding, Location, Policy, Report, Scanner
from security_pipeline.pipeline import new_report, snapshot
from security_pipeline.policies import evaluate
from security_pipeline.reporting import publish

VERSION = "0.71.1"
POLICY_DIR = ASSETS / "kubernetes"
MAX_MANIFESTS = 200
CHECKOUT = "source"
KIND = re.compile(r"^kind:\s*\S+", re.MULTILINE)
API_VERSION = re.compile(r"^apiVersion:\s*\S+", re.MULTILINE)

# Catálogo central: o texto e a severidade publicados vêm daqui, nunca do consumidor.
RULES: dict[str, tuple[str, str, str]] = {
    "K8S-001": ("high", "Container privilegiado", "Remover securityContext.privileged."),
    "K8S-002": (
        "medium",
        "Escalonamento de privilégio não bloqueado",
        "Definir allowPrivilegeEscalation: false.",
    ),
    "K8S-003": (
        "medium",
        "Execução como root não impedida",
        "Definir runAsNonRoot: true no container ou no pod.",
    ),
    "K8S-004": (
        "high",
        "Namespace de rede, PID ou IPC do host compartilhado",
        "Remover hostNetwork, hostPID e hostIPC.",
    ),
    "K8S-005": ("high", "Volume hostPath montado", "Usar volumes que não exponham o nó."),
    "K8S-006": (
        "medium",
        "Imagem sem tag imutável ou digest",
        "Fixar a imagem por versão específica ou digest sha256.",
    ),
    "K8S-007": (
        "high",
        "Capability perigosa adicionada",
        "Remover ALL, SYS_ADMIN e NET_ADMIN de capabilities.add.",
    ),
    "K8S-008": ("low", "Limites de recursos ausentes", "Definir resources.limits.memory."),
}


def kubernetes_policy() -> Policy:
    return Policy.model_validate(
        {
            "schema_version": "1.0.0",
            "id": "kubernetes-policy",
            "version": "1.0.0",
            "required_scanners": ["conftest"],
            "thresholds": {"critical": 0, "high": 0, "medium": 10, "unknown": 0},
            "secrets": {"block_on_detection": True},
            "execution": {"fail_on_required_scanner_error": True},
            "exceptions": [],
        }
    )


def policy_digest() -> str:
    digest = hashlib.sha256()
    for path in sorted(POLICY_DIR.glob("*.rego")):
        digest.update(path.name.encode() + b"\0" + path.read_bytes())
    return "sha256:" + digest.hexdigest()


def discover(source: Path) -> list[str]:
    """Seleciona somente YAML com apiVersion/kind; evita avaliar arquivos não Kubernetes."""
    found = []
    for path in sorted(source.rglob("*")):
        if path.suffix not in {".yaml", ".yml"} or not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if API_VERSION.search(text) and KIND.search(text):
            found.append(path.relative_to(source).as_posix())
    if len(found) > MAX_MANIFESTS:
        raise ValueError("manifest_limit")
    return found


def parse_findings(raw: bytes, expected: list[str], code: int) -> list[Finding]:
    data = json.loads(raw, object_pairs_hook=unique_pairs)
    if not isinstance(data, list) or len(data) != len(expected):
        raise ValueError("unexpected_conftest_output")
    findings: dict[str, Finding] = {}
    seen: set[str] = set()
    for item in data:
        if (
            not isinstance(item, dict)
            or item.get("namespace") != "main"
            or not isinstance(item.get("successes", 0), int)
            or set(item) - {"filename", "namespace", "successes", "failures"}
        ):
            raise ValueError("unexpected_conftest_output")
        filename = item.get("filename")
        if not isinstance(filename, str) or not filename.startswith(CHECKOUT + "/"):
            raise ValueError("unexpected_conftest_output")
        name = filename.removeprefix(CHECKOUT + "/")
        if name not in expected or name in seen:
            raise ValueError("unexpected_conftest_output")
        seen.add(name)
        for failure in item.get("failures", []):
            metadata = failure.get("metadata") if isinstance(failure, dict) else None
            if not isinstance(metadata, dict):
                raise ValueError("unexpected_conftest_rule")
            rule = metadata.get("rule")
            if rule not in RULES or metadata.get("severity") != RULES[rule][0]:
                raise ValueError("unexpected_conftest_rule")
            severity, title, remediation = RULES[rule]
            result = Finding(
                fingerprint=fingerprint(["conftest", rule, name]),
                scanner_id="conftest",
                category="iac",
                rule_id=rule,
                title=title,
                severity=severity,  # type: ignore[arg-type]
                cwe=[],
                cve=[],
                location=Location(path=name),
                remediation=remediation,
                confidence="high",
            )
            findings[result.fingerprint] = result
    if (code == 1) != bool(findings):
        raise ValueError("conftest_exit_inconsistent")
    return list(findings.values())


def run_kubernetes(repo: Path, tool: Tool, output: Path, timeout: float = 120) -> Report:
    repo = repo.resolve(strict=True)
    if not repo.is_dir() or output.resolve().is_relative_to(repo) or not 0 < timeout <= 300:
        raise ValueError("invalid_kubernetes_inputs")
    policy = kubernetes_policy()
    report = new_report(policy)
    report.requested_scanners = ["conftest"]
    started = time.monotonic()
    status = "failed"
    reason = "conftest_incomplete"
    findings: list[Finding] = []
    with tempfile.TemporaryDirectory(prefix="secforge-k8s-") as temporary:
        root = Path(temporary)
        home, checkout = root / "home", root / CHECKOUT
        home.mkdir()
        checkout.mkdir()
        try:
            executable = verify_tool(tool, repo)
            snapshot(repo, checkout)
            state, code, raw = capture([str(executable), "--version"], root, home, 10)
            if state != "completed" or code != 0 or f"Conftest: {VERSION}" not in raw.decode():
                raise ValueError("conftest_version_mismatch")
            manifests = discover(checkout)
            if not manifests:
                status, reason = "not_applicable", "no_kubernetes_manifests"
            else:
                args = [
                    str(executable),
                    "test",
                    "--policy",
                    str(POLICY_DIR),
                    "--output",
                    "json",
                    "--no-color",
                    *[f"{CHECKOUT}/{name}" for name in manifests],
                ]
                status, code, raw = capture(args, root, home, timeout)
                if status == "completed":
                    if code not in (0, 1):
                        raise ValueError("conftest_execution_failed")
                    findings = parse_findings(raw, manifests, code)
                    reason = f"manifests_evaluated:{len(manifests)}"
        except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
            status, findings = "failed", []
    report.findings = findings
    report.scanners = [
        Scanner(
            id="conftest",
            version=VERSION,
            required=True,
            status=status,  # type: ignore[arg-type]
            duration_ms=int((time.monotonic() - started) * 1000),
            findings_count=len(findings),
            binary_digest=tool.sha256,
            rules_digest=policy_digest(),
            reason=reason,
        )
    ]
    report.gate = evaluate(report, policy, datetime.now(UTC))
    publish(report, output)
    return report
