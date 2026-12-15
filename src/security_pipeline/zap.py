"""OWASP ZAP em modo baseline passivo contra um laboratório HTTP próprio do core."""

import hashlib
import json
import re
import tempfile
import threading
import time
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from security_pipeline.adapters import fingerprint
from security_pipeline.config import ASSETS, unique_pairs
from security_pipeline.execution import Tool, capture, verify_tool
from security_pipeline.models import Finding, Location, Policy, Report, Scanner
from security_pipeline.pipeline import new_report
from security_pipeline.policies import evaluate
from security_pipeline.reporting import publish

VERSION = "2.17.1"
PLAN = ASSETS / "zap-plan.yaml"
MAX_REPORT_BYTES = 4 * 1024 * 1024
MAX_REQUESTS = 100
ALLOWED_PATHS = {"/", "/page", "/robots.txt", "/sitemap.xml"}
PAGE = b'<html><head><title>lab</title></head><body><a href="/page">p</a></body></html>'
SAFE_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; "
    "form-action 'none'; base-uri 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
    "Permissions-Policy": "geolocation=()",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
}
# Catálogo central; o texto livre do ZAP nunca é publicado.
TITLES = {
    "10010": "Cookie sem a flag HttpOnly",
    "10020": "Proteção anti-clickjacking ausente",
    "10021": "Cabeçalho X-Content-Type-Options ausente",
    "10038": "Cabeçalho Content-Security-Policy ausente",
    "10054": "Cookie sem atributo SameSite",
    "10055": "Content-Security-Policy sem diretiva de fallback",
}
SEVERITY = {"3": "high", "2": "medium", "1": "low", "0": "info"}
CONFIDENCE = {"3": "high", "2": "medium", "1": "low"}


class LabServer(HTTPServer):
    def __init__(self, mode: str) -> None:
        self.mode = mode
        self.observed = 0
        self.root_hits = 0
        self.unexpected = 0
        super().__init__(("127.0.0.1", 0), LabHandler)


class LabHandler(BaseHTTPRequestHandler):
    server: LabServer

    def version_string(self) -> str:
        return "lab"

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        self.server.observed += 1
        if path not in ALLOWED_PATHS:
            self.server.unexpected += 1
        if path == "/":
            self.server.root_hits += 1
        found = path in {"/", "/page"}
        body = PAGE if found else b"not found"
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        if self.server.mode == "safe":
            for key, value in SAFE_HEADERS.items():
                self.send_header(key, value)
        elif found:
            self.send_header("Set-Cookie", "session=lab")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:
        return


def location_for(uri: str, target: str) -> Location:
    if not uri.startswith(target):
        raise ValueError("unexpected_zap_uri")
    path = urlsplit(uri).path
    try:
        return Location(path="lab" + ("" if path in {"", "/"} else path))
    except ValueError:
        return Location(path="lab")


def parse_findings(raw: bytes, target: str) -> list[Finding]:
    data = json.loads(raw, object_pairs_hook=unique_pairs)
    sites = data["site"] if isinstance(data, dict) else None
    if not isinstance(sites, list) or len(sites) > 1:
        raise ValueError("unexpected_zap_report")
    findings: dict[str, Finding] = {}
    for site in sites:
        if site.get("@name") != target or not isinstance(site.get("alerts"), list):
            raise ValueError("unexpected_zap_report")
        for alert in site["alerts"]:
            plugin = alert["pluginid"]
            if not re.fullmatch(r"[0-9]{1,6}", plugin) or alert["riskcode"] not in SEVERITY:
                raise ValueError("unexpected_zap_alert")
            cwe = alert.get("cweid", "0")
            for instance in alert["instances"]:
                location = location_for(instance["uri"], target)
                finding = Finding(
                    fingerprint=fingerprint(["zap", plugin, location.path]),
                    scanner_id="zap",
                    category="dast",
                    rule_id=f"zap-{plugin}",
                    title=TITLES.get(plugin, f"Alerta passivo do ZAP (plugin {plugin})"),
                    severity=SEVERITY[alert["riskcode"]],  # type: ignore[arg-type]
                    cwe=[f"CWE-{cwe}"] if re.fullmatch(r"[1-9][0-9]{0,5}", str(cwe)) else [],
                    cve=[],
                    location=location,
                    remediation="Corrigir a configuração indicada pelo alerta do ZAP.",
                    confidence=CONFIDENCE.get(alert.get("confidence", ""), "unknown"),  # type: ignore[arg-type]
                )
                findings[finding.fingerprint] = finding
    return sorted(findings.values(), key=lambda f: f.fingerprint)


def lab_policy() -> Policy:
    return Policy.model_validate(
        {
            "schema_version": "1.0.0",
            "id": "zap-lab",
            "version": "1.0.0",
            "required_scanners": ["zap"],
            "thresholds": {"critical": 0, "high": 0, "medium": 0, "unknown": 0},
            "secrets": {"block_on_detection": True},
            "execution": {"fail_on_required_scanner_error": True},
            "exceptions": [],
        }
    )


def check_java(java: Path, root: Path, home: Path) -> None:
    if not java.is_absolute() or not java.is_file():
        raise ValueError("untrusted_java_path")
    state, code, raw = capture([str(java), "-version"], root, home, 10, merge_stderr=True)
    if state != "completed" or code != 0 or not re.search(r'version "(17|21)\.', raw.decode()):
        raise ValueError("java_version_unsupported")


def run_lab(
    tool: Tool, java: Path, output: Path, mode: Literal["safe", "vulnerable"] = "safe"
) -> Report:
    if mode not in {"safe", "vulnerable"}:
        raise ValueError("invalid_lab_mode")
    policy = lab_policy()
    report = new_report(policy)
    report.requested_scanners = ["zap"]
    started = time.monotonic()
    status, reason = "failed", "zap_lab_incomplete"
    findings: list[Finding] = []
    with tempfile.TemporaryDirectory(prefix="secforge-zap-") as temporary:
        root = Path(temporary)
        home, results = root / "home", root / "results"
        home.mkdir()
        results.mkdir()
        try:
            jar = verify_tool(tool, root)
            check_java(java, root, home)
            state, code, raw = capture(
                [str(java), "-jar", str(jar), "-version", "-dir", str(home)],
                root,
                home,
                60,
                merge_stderr=True,
            )
            if state != "completed" or code != 0 or VERSION not in raw.decode().split():
                raise ValueError("zap_version_mismatch")
            with LabServer(mode) as server:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    target = f"http://127.0.0.1:{server.server_address[1]}"
                    plan = root / "plan.yaml"
                    plan.write_text(
                        PLAN.read_text(encoding="utf-8")
                        .replace("@TARGET@", target)
                        .replace("@REPORT_DIR@", str(results)),
                        encoding="utf-8",
                    )
                    status, code, raw = capture(
                        [
                            str(java),
                            "-Xmx768m",
                            "-jar",
                            str(jar),
                            "-cmd",
                            "-silent",
                            "-dir",
                            str(home),
                            "-autorun",
                            str(plan),
                        ],
                        root,
                        home,
                        240,
                    )
                    if status == "completed":
                        output_file = results / "zap-report.json"
                        if (
                            code != 0
                            or b"Automation plan succeeded" not in raw
                            or server.root_hits < 1
                            or server.observed > MAX_REQUESTS
                            or server.unexpected
                            or output_file.stat().st_size > MAX_REPORT_BYTES
                        ):
                            raise ValueError("zap_incomplete")
                        findings = parse_findings(output_file.read_bytes(), target)
                        reason = f"lab_requests_observed:{server.observed}"
                finally:
                    server.shutdown()
                    thread.join(timeout=2)
        except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
            status, findings, reason = "failed", [], "zap_lab_incomplete"
    report.findings = findings
    report.scanners = [
        Scanner(
            id="zap",
            version=VERSION,
            required=True,
            status=status,  # type: ignore[arg-type]
            duration_ms=int((time.monotonic() - started) * 1000),
            findings_count=len(findings),
            binary_digest=tool.sha256,
            rules_digest="sha256:" + hashlib.sha256(PLAN.read_bytes()).hexdigest(),
            reason=reason if status == "completed" else "zap_lab_incomplete",
        )
    ]
    report.gate = evaluate(report, policy, datetime.now(UTC))
    publish(report, output)
    return report
