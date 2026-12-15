"""Verificação de checksums e de atestações de proveniência de distribuições."""

import hashlib
import os
import re
import subprocess
from pathlib import Path

REPOSITORY = re.compile(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}")
ARTIFACT = re.compile(r"secforge_pipelines-[0-9]+\.[0-9]+\.[0-9]+(?:-py3-none-any\.whl|\.tar\.gz)")
SIGNER_PATH = ".github/workflows/provenance.yml"
SOURCE_REF = "refs/heads/main"
MAX_ARTIFACT_BYTES = 64 * 1024 * 1024
EXTRA_FILES = {"SHA256SUMS", "NOTES.md"}


class ProvenanceError(ValueError):
    """Integridade ou proveniência não comprovadas; nunca tratar como aprovação."""


def verify_checksums(dist: Path) -> dict[str, str]:
    """Confere SHA256SUMS contra os arquivos reais e recusa nomes ou arquivos extras."""
    dist = dist.resolve(strict=True)
    entries = {p.name: p for p in dist.iterdir()}
    if any(p.is_symlink() or not p.is_file() for p in entries.values()):
        raise ProvenanceError("invalid_distribution_entry")
    artifacts = {name for name in entries if ARTIFACT.fullmatch(name)}
    if len(artifacts) != 2 or set(entries) - artifacts - EXTRA_FILES or "SHA256SUMS" not in entries:
        raise ProvenanceError("unexpected_distribution_files")
    declared: dict[str, str] = {}
    for line in entries["SHA256SUMS"].read_text(encoding="utf-8").splitlines():
        digest, separator, name = line.partition("  ")
        if (
            separator != "  "
            or name not in artifacts
            or name in declared
            or not re.fullmatch(r"[0-9a-f]{64}", digest)
        ):
            raise ProvenanceError("invalid_checksum_manifest")
        declared[name] = digest
    if set(declared) != artifacts:
        raise ProvenanceError("checksum_manifest_incomplete")
    for name, digest in declared.items():
        if entries[name].stat().st_size > MAX_ARTIFACT_BYTES:
            raise ProvenanceError("artifact_too_large")
        with entries[name].open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise ProvenanceError("checksum_mismatch")
    return declared


def verify_provenance(
    dist: Path,
    repository: str,
    gh: Path,
    *,
    source_digest: str | None = None,
    bundle: Path | None = None,
    timeout: float = 120,
) -> list[str]:
    """Exige que o GitHub/Sigstore atestem cada distribuição pelo workflow e ref esperados."""
    if not REPOSITORY.fullmatch(repository) or not gh.is_absolute() or not gh.is_file():
        raise ValueError("invalid_provenance_inputs")
    if source_digest is not None and not re.fullmatch(r"[0-9a-f]{40}", source_digest):
        raise ValueError("invalid_source_digest")
    if not 0 < timeout <= 300:
        raise ValueError("invalid_timeout")
    dist = dist.resolve(strict=True)
    if gh.resolve().is_relative_to(dist):
        raise ValueError("untrusted_gh_path")
    names = sorted(verify_checksums(dist))
    environment = {"PATH": os.defpath, "HOME": os.environ.get("HOME", "/nonexistent")}
    if token := os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN"):
        environment["GH_TOKEN"] = token
    for name in names:
        command = [
            str(gh),
            "attestation",
            "verify",
            str(dist / name),
            "--repo",
            repository,
            "--signer-workflow",
            f"{repository}/{SIGNER_PATH}",
            "--source-ref",
            SOURCE_REF,
            "--predicate-type",
            "https://slsa.dev/provenance/v1",
            "--deny-self-hosted-runners",
        ]
        if source_digest:
            command += ["--source-digest", source_digest]
        if bundle:
            command += ["--bundle", str(bundle)]
        try:
            result = subprocess.run(  # noqa: S603 — argumentos centrais, sem shell
                command,
                env=environment,
                capture_output=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise ProvenanceError("attestation_verification_unavailable") from error
        if result.returncode != 0:
            raise ProvenanceError("attestation_verification_failed:" + name)
    return names
