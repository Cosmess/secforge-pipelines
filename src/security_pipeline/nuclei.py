"""Nuclei em laboratório HTTP próprio; não aceita alvos ou templates externos."""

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

from security_pipeline.adapters import fingerprint
from security_pipeline.config import ASSETS, unique_pairs
from security_pipeline.execution import Tool, capture, verify_tool
from security_pipeline.models import Finding, Location, Policy, Report, Scanner
from security_pipeline.pipeline import new_report
from security_pipeline.policies import evaluate
from security_pipeline.reporting import publish

VERSION = "3.11.1"
TEMPLATE_ID = "secforge-lab-debug-exposure"


class LabServer(HTTPServer):
    def __init__(self, mode: str) -> None:
        self.mode = mode
        self.observed = 0
        self.unexpected = 0
        super().__init__(("127.0.0.1", 0), LabHandler)


class LabHandler(BaseHTTPRequestHandler):
    server: LabServer

    def do_GET(self) -> None:
        if self.path != "/health":
            self.server.unexpected += 1
            self.send_error(404)
            return
        self.server.observed += 1
        self.send_response(200)
        self.send_header("X-Secforge-Lab", "true")
        if self.server.mode == "vulnerable":
            self.send_header("X-Secforge-Debug", "enabled")
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"lab":"secforge"}')

    def log_message(self, format: str, *args: Any) -> None:
        return


def parse_findings(raw: bytes, target: str) -> list[Finding]:
    findings = []
    for line in raw.splitlines():
        item = json.loads(line, object_pairs_hook=unique_pairs)
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("info"), dict)
            or item.get("template-id") != TEMPLATE_ID
            or item.get("type") != "http"
            or item.get("info", {}).get("severity") != "high"
            or item.get("matched-at") != target + "/health"
        ):
            raise ValueError("unexpected_nuclei_result")
        findings.append(
            Finding(
                fingerprint=fingerprint(["nuclei", TEMPLATE_ID, "lab/health"]),
                scanner_id="nuclei",
                category="dast",
                rule_id=TEMPLATE_ID,
                title="Depuração habilitada no laboratório controlado",
                severity="high",
                cwe=[],
                cve=[],
                location=Location(path="lab/health"),
                remediation="Desabilitar o modo de depuração antes de expor o serviço.",
                confidence="high",
            )
        )
    return list({f.fingerprint: f for f in findings}.values())


def lab_policy() -> Policy:
    return Policy.model_validate(
        {
            "schema_version": "1.0.0",
            "id": "nuclei-lab",
            "version": "1.0.0",
            "required_scanners": ["nuclei"],
            "thresholds": {"critical": 0, "high": 0, "medium": 0, "unknown": 0},
            "secrets": {"block_on_detection": True},
            "execution": {"fail_on_required_scanner_error": True},
            "exceptions": [],
        }
    )


def run_lab(tool: Tool, output: Path, mode: Literal["safe", "vulnerable"] = "safe") -> Report:
    if mode not in {"safe", "vulnerable"}:
        raise ValueError("invalid_lab_mode")
    policy = lab_policy()
    report = new_report(policy)
    report.requested_scanners = ["nuclei"]
    started = time.monotonic()
    status = "failed"
    findings: list[Finding] = []
    observed = 0
    with tempfile.TemporaryDirectory(prefix="secforge-nuclei-") as temporary:
        root = Path(temporary)
        home = root / "home"
        home.mkdir()
        try:
            executable = verify_tool(tool, root)
            state, code, raw = capture(
                [str(executable), "-version", "-no-color"], root, home, 10, merge_stderr=True
            )
            if (
                state != "completed"
                or code != 0
                or not re.search(r"Nuclei Engine Version: v3\.11\.1(?:\s|$)", raw.decode())
            ):
                raise ValueError("nuclei_version_mismatch")
            with LabServer(mode) as server:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    target = f"http://127.0.0.1:{server.server_address[1]}"
                    args = [
                        str(executable),
                        "-u",
                        target,
                        "-t",
                        str(ASSETS / "nuclei-lab.yaml"),
                        "-config",
                        str(ASSETS / "nuclei-config.yml"),
                        "-type",
                        "http",
                        "-duc",
                        "-ni",
                        "-dr",
                        "-no-httpx",
                        "-no-stdin",
                        "-silent",
                        "-no-color",
                        "-jsonl",
                        "-omit-raw",
                        "-omit-template",
                        "-rl",
                        "2",
                        "-c",
                        "1",
                        "-bs",
                        "1",
                        "-timeout",
                        "3",
                        "-retries",
                        "0",
                    ]
                    status, code, raw = capture(args, root, home, 45)
                    observed = server.observed
                    if status == "completed":
                        if code != 0 or observed < 1 or observed > 2 or server.unexpected:
                            raise ValueError("nuclei_incomplete")
                        findings = parse_findings(raw, target)
                finally:
                    server.shutdown()
                    thread.join(timeout=2)
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            status, findings = "failed", []
    report.findings = findings
    report.scanners = [
        Scanner(
            id="nuclei",
            version=VERSION,
            required=True,
            status=status,  # type: ignore[arg-type]
            duration_ms=int((time.monotonic() - started) * 1000),
            findings_count=len(findings),
            binary_digest=tool.sha256,
            rules_digest="sha256:"
            + hashlib.sha256((ASSETS / "nuclei-lab.yaml").read_bytes()).hexdigest(),
            reason="lab_http_requests_observed:" + str(observed)
            if status == "completed"
            else "nuclei_lab_incomplete",
        )
    ]
    report.gate = evaluate(report, policy, datetime.now(UTC))
    publish(report, output)
    return report
