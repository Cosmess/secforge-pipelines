"""Instala somente ferramentas centrais fixadas; nunca consulta arquivos do consumidor."""

import hashlib
import io
import json
import os
import subprocess
import tarfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCANNERS = {"semgrep", "sca", "gitleaks"}


def install(scanner: str, destination: Path) -> Path:
    if scanner not in SCANNERS | {"syft", "nuclei", "conftest"}:
        raise ValueError("unsupported_scanner")
    destination.mkdir(parents=True, exist_ok=True)
    if scanner == "semgrep":
        environment = destination / "semgrep-env"
        subprocess.run(["uv", "venv", str(environment), "--python", "3.12.12"], check=True)  # noqa: S603,S607
        subprocess.run(  # noqa: S603 — argumentos centrais
            [  # noqa: S607 — ferramenta instalada no runner
                "uv",
                "pip",
                "sync",
                "--python",
                str(environment / "bin/python"),
                "--require-hashes",
                str(ROOT / "tools/semgrep-requirements.lock"),
            ],
            check=True,
        )  # noqa: S603,S607
        return environment / "bin/semgrep"
    manifest = json.loads((ROOT / "tools/scanners-linux.json").read_text())
    item = manifest[scanner]
    request = urllib.request.Request(  # noqa: S310 — manifesto central fixado
        item["url"], headers={"User-Agent": "secforge-bootstrap"}
    )
    with urllib.request.urlopen(request, timeout=90) as response:  # noqa: S310 — URL central revisada
        raw = response.read(100 * 1024 * 1024 + 1)
    if len(raw) > 100 * 1024 * 1024 or hashlib.sha256(raw).hexdigest() != item["sha256"]:
        raise ValueError("download_integrity_failure")
    if scanner == "nuclei":
        with zipfile.ZipFile(io.BytesIO(raw)) as stream:
            members = [member for member in stream.infolist() if member.filename == "nuclei"]
            if len(members) != 1:
                raise ValueError("invalid_archive_member")
            member = members[0]
            if (
                member.is_dir()
                or member.file_size > 200 * 1024 * 1024
                or (member.external_attr >> 16) & 0o170000 not in {0, 0o100000}
            ):
                raise ValueError("invalid_archive_member")
            binary = destination / "nuclei"
            binary.write_bytes(stream.read(member))
            binary.chmod(0o755)
            return binary
    archive = destination / "scanner.tar.gz"
    archive.write_bytes(raw)
    try:
        with tarfile.open(archive) as stream:
            member = stream.getmember(item["member"])
            if not member.isfile() or member.size > 200 * 1024 * 1024:
                raise ValueError("invalid_archive_member")
            source = stream.extractfile(member)
            if source is None:
                raise ValueError("missing_binary")
            binary = destination / item["member"]
            binary.write_bytes(source.read())
            binary.chmod(0o755)
            return binary
    finally:
        archive.unlink(missing_ok=True)


def main() -> None:
    scanner = os.environ["SECFORGE_SCANNER"]
    destination = Path(os.environ["RUNNER_TEMP"]) / "secforge-tools" / scanner
    executable = install("sca" if scanner in {"container", "iac"} else scanner, destination)
    digest = "sha256:" + hashlib.sha256(executable.read_bytes()).hexdigest()
    tool = {"path": str(executable), "sha256": digest}
    # Os jobs executam apenas o scanner selecionado; entradas restantes não são executadas.
    (destination.parent / "toolchain.json").write_text(
        json.dumps({name: tool for name in SCANNERS}), encoding="utf-8"
    )


if __name__ == "__main__":
    main()
