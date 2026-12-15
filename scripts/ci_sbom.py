"""Executa SBOM usando core fixado e diretório consumidor validado."""

import os
from pathlib import Path

from security_pipeline.config import read_json
from security_pipeline.execution import Toolchain
from security_pipeline.github import Inputs, resolve_consumer
from security_pipeline.sbom import generate_sbom


def main() -> None:
    inputs = Inputs(
        repo_path=os.environ["SECFORGE_REPO_PATH"],
        artifact_prefix=os.environ["SECFORGE_ARTIFACT_PREFIX"],
    )
    repo = resolve_consumer(Path(os.environ["SECFORGE_CONSUMER"]), inputs)
    tools = Toolchain.model_validate(read_json(Path(os.environ["SECFORGE_TOOLCHAIN"])))
    generate_sbom(repo, tools.sca, Path(os.environ["SECFORGE_OUTPUT"]) / "sbom.cdx.json")


if __name__ == "__main__":
    main()
