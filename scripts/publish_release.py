"""Publica release imutável somente do commit principal validado."""

import hashlib
import json
import os
import re
import subprocess
from pathlib import Path


def gh(*args: str) -> str:
    return subprocess.check_output(["gh", *args], text=True)  # noqa: S603,S607 — argumentos centrais


def main() -> None:
    if os.environ["GITHUB_REF"] != "refs/heads/main":
        raise ValueError("release_requires_main")
    repo = os.environ["GITHUB_REPOSITORY"]
    sha = os.environ["GITHUB_SHA"]
    if repo != "Cosmess/secforge-pipelines" or not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("invalid_release_origin")
    if os.environ.get("GITHUB_ACTIONS") == "true":
        # A API da configuração exige Administration:read, ausente no token mínimo do job.
        if os.environ.get("SECFORGE_IMMUTABILITY_CONFIRMED") != "true":
            raise ValueError("immutable_policy_confirmation_required")
    elif not json.loads(gh("api", f"repos/{repo}/immutable-releases"))["enabled"]:
        raise ValueError("immutable_releases_required")
    path = Path(os.environ["SECFORGE_RELEASE_DIST"])
    expected_names = {
        "secforge_pipelines-0.1.0-py3-none-any.whl",
        "secforge_pipelines-0.1.0.tar.gz",
    }
    lines = (path / "SHA256SUMS").read_text().splitlines()
    observed = set()
    for line in lines:
        digest, name = line.split("  ", 1)
        if (
            name not in expected_names
            or name in observed
            or not re.fullmatch(r"[0-9a-f]{64}", digest)
        ):
            raise ValueError("invalid_checksum_manifest")
        observed.add(name)
        if hashlib.sha256((path / name).read_bytes()).hexdigest() != digest:
            raise ValueError("release_integrity_failure")
    if observed != expected_names:
        raise ValueError("release_assets_missing")
    # Criação sem força: tag/release existentes nunca são sobrescritos.
    gh("api", f"repos/{repo}/git/refs", "-f", "ref=refs/tags/v0.1.0", "-f", f"sha={sha}")
    gh(
        "release",
        "create",
        "v0.1.0",
        "--repo",
        repo,
        "--verify-tag",
        "--draft",
        "--title",
        "v0.1.0 — Pipelines de segurança",
        "--notes-file",
        str(path / "NOTES.md"),
        *(str(path / name) for name in sorted(expected_names)),
        str(path / "SHA256SUMS"),
    )
    gh("release", "edit", "v0.1.0", "--repo", repo, "--draft=false")
    release = json.loads(gh("api", f"repos/{repo}/releases/tags/v0.1.0"))
    if not release.get("immutable"):
        raise ValueError("release_not_immutable")
    print(release["html_url"])


if __name__ == "__main__":
    main()
