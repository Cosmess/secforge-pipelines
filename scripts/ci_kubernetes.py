"""Executa as políticas Kubernetes centrais sobre o diretório consumidor validado."""

import os
from pathlib import Path

from security_pipeline.config import read_json
from security_pipeline.execution import Toolchain
from security_pipeline.github import Inputs, github_source, resolve_consumer
from security_pipeline.kubernetes import run_kubernetes
from security_pipeline.policies import EXIT_CODES
from security_pipeline.reporting import markdown, publish


def main() -> int:
    inputs = Inputs(
        repo_path=os.environ["SECFORGE_REPO_PATH"],
        artifact_prefix=os.environ["SECFORGE_ARTIFACT_PREFIX"],
    )
    repo = resolve_consumer(Path(os.environ["SECFORGE_CONSUMER"]), inputs)
    tools = Toolchain.model_validate(read_json(Path(os.environ["SECFORGE_TOOLCHAIN"])))
    output = Path(os.environ["SECFORGE_OUTPUT"])
    report = run_kubernetes(repo, tools.sca, output)
    report.source = github_source(dict(os.environ))
    publish(report, output)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with Path(summary).open("a", encoding="utf-8") as stream:
            stream.write(markdown(report))
    return EXIT_CODES[report.gate.status]


if __name__ == "__main__":
    raise SystemExit(main())
