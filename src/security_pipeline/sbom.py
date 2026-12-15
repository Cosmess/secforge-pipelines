"""Inventário CycloneDX sanitizado; não representa análise de vulnerabilidades."""

import hashlib
import json
import re
import tempfile
from pathlib import Path
from typing import Any
from uuid import uuid4

from security_pipeline.config import ASSETS, unique_pairs
from security_pipeline.execution import Tool, capture, verify_tool
from security_pipeline.pipeline import snapshot
from security_pipeline.reporting import write_atomic

SYFT_VERSION = "1.57.2"


class NoSupportedPackages(ValueError):
    """Nenhum pacote suportado foi identificado; não produzir SBOM vazio como sucesso."""


def sanitize_bom(data: Any) -> dict[str, Any]:
    if (
        not isinstance(data, dict)
        or data.get("bomFormat") != "CycloneDX"
        or data.get("specVersion") != "1.6"
        or not isinstance(data.get("components", []), list)
    ):
        raise ValueError("invalid_cyclonedx")
    components: dict[str, dict[str, str]] = {}
    for item in data.get("components", []):
        if item.get("type") == "file":
            continue
        if item.get("type") not in {"library", "application", "framework"}:
            raise ValueError("unsupported_component")
        name, version = item.get("name"), item.get("version")
        if (
            not isinstance(name, str)
            or not isinstance(version, str)
            or not re.fullmatch(r"[A-Za-z0-9@._/+:%-]{1,200}", name)
            or not re.fullmatch(r"[A-Za-z0-9._+!:%-]{1,200}", version)
        ):
            raise ValueError("invalid_package_identity")
        purl = item.get("purl")
        if not isinstance(purl, str) or not re.fullmatch(
            r"pkg:[a-z0-9.+-]+/[A-Za-z0-9@._/+:%!-]{1,500}", purl
        ):
            raise ValueError("invalid_package_url")
        identity = json.dumps([item["type"], name, version, purl], separators=(",", ":"))
        reference = "sha256:" + hashlib.sha256(identity.encode()).hexdigest()
        components[reference] = {
            "type": item["type"],
            "name": name,
            "version": version,
            "purl": purl,
            "bom-ref": reference,
        }
    if not components:
        raise NoSupportedPackages("no_supported_packages")
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:" + str(uuid4()),
        "version": 1,
        "metadata": {
            "tools": {
                "components": [{"type": "application", "name": "syft", "version": SYFT_VERSION}]
            }
        },
        "components": [components[key] for key in sorted(components)],
    }


def generate_sbom(repo: Path, tool: Tool, output: Path, timeout: float = 120) -> dict[str, Any]:
    repo = repo.resolve(strict=True)
    if not repo.is_dir() or output.resolve().is_relative_to(repo) or not 0 < timeout <= 300:
        raise ValueError("invalid_sbom_inputs")
    executable = verify_tool(tool, repo)
    with tempfile.TemporaryDirectory(prefix="secforge-sbom-") as temporary:
        root = Path(temporary)
        home, source = root / "home", root / "source"
        home.mkdir()
        source.mkdir()
        snapshot(repo, source)
        status, code, raw = capture([str(executable), "version"], root, home, min(timeout, 10))
        if status != "completed" or code != 0 or SYFT_VERSION not in raw.decode().split():
            raise ValueError("syft_version_mismatch")
        status, code, raw = capture(
            [
                str(executable),
                "scan",
                "dir:.",
                "--config",
                str(ASSETS / "syft.yml"),
                "--output",
                "cyclonedx-json@1.6",
                "--source-name",
                "consumer",
            ],
            source,
            home,
            timeout,
        )
        if status != "completed" or code != 0:
            raise ValueError("sbom_execution_incomplete")
        bom = sanitize_bom(json.loads(raw, object_pairs_hook=unique_pairs))
    write_atomic(output, json.dumps(bom, indent=2) + "\n")
    write_atomic(
        output.with_suffix(".status.json"),
        json.dumps(
            {
                "status": "completed",
                "scope": "inventory_only",
                "engine": "syft",
                "version": SYFT_VERSION,
                "binary_digest": tool.sha256,
                "sbom_digest": "sha256:" + hashlib.sha256(output.read_bytes()).hexdigest(),
                "components_count": len(bom["components"]),
            },
            indent=2,
        )
        + "\n",
    )
    return bom
