"""Publicação atômica de contratos e Markdown sem texto livre dos scanners."""

import json
import os
import tempfile
from collections import Counter
from pathlib import Path

from security_pipeline.models import Report


def markdown(report: Report) -> str:
    counts = Counter(f.severity for f in report.findings)
    lines = [
        "# Relatório de segurança",
        "",
        f"Status: **{report.gate.status}**",
        "",
        f"Execução: `{report.report_id}`",
        "",
        "| Severidade | Ocorrências |",
        "|---|---:|",
    ]
    for severity in ("critical", "high", "medium", "low", "info", "unknown"):
        lines.append(f"| {severity} | {counts[severity]} |")
    lines.extend(
        [
            "",
            "O status considera a política efetiva e a execução obrigatória.",
            "Ausência de findings não comprova ausência de vulnerabilidades.",
        ]
    )
    return "\n".join(lines) + "\n"


def write_atomic(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=path.parent, delete=False
    ) as f:
        temporary = Path(f.name)
        try:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def publish(report: Report, output: Path) -> None:
    write_atomic(
        output / "report.json", json.dumps(report.model_dump(mode="json"), indent=2) + "\n"
    )
    write_atomic(output / "report.md", markdown(report))
