"""Executa somente o controle de IA do core e publica correlação do mesmo run."""

import os
from pathlib import Path
from typing import Literal

from security_pipeline.ai_eval import run_lab
from security_pipeline.github import Inputs, github_source
from security_pipeline.policies import EXIT_CODES
from security_pipeline.reporting import markdown, publish


def main() -> int:
    Inputs(artifact_prefix=os.environ["SECFORGE_ARTIFACT_PREFIX"]).validate_bounds()
    mode: Literal["safe", "vulnerable"] = "safe"
    requested = os.environ["SECFORGE_LAB_MODE"]
    if requested == "vulnerable":
        mode = "vulnerable"
    elif requested != "safe":
        raise ValueError("invalid_lab_mode")
    output = Path(os.environ["SECFORGE_OUTPUT"])
    report = run_lab(output, mode)
    report.source = github_source(dict(os.environ))
    publish(report, output)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with Path(summary).open("a", encoding="utf-8") as stream:
            stream.write(markdown(report))
    return EXIT_CODES[report.gate.status]


if __name__ == "__main__":
    raise SystemExit(main())
