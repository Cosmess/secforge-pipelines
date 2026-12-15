"""Constrói duas vezes e exige artefatos reproduzíveis antes de publicar."""

import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    notes = ROOT / f"docs/release-notes-v{version}.md"
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version) or not notes.is_file():
        raise ValueError("unexpected_release_version")
    env = dict(os.environ)
    env["SOURCE_DATE_EPOCH"] = subprocess.check_output(  # noqa: S603
        ["git", "show", "-s", "--format=%ct", "HEAD"],  # noqa: S607 — Git do runner
        cwd=ROOT,
        text=True,
    ).strip()
    with tempfile.TemporaryDirectory() as temporary:
        outputs = []
        for name in ("first", "second"):
            target = Path(temporary) / name
            subprocess.run(["uv", "build", "--out-dir", str(target)], cwd=ROOT, env=env, check=True)  # noqa: S603,S607
            outputs.append(
                {
                    p.name: p.read_bytes()
                    for p in target.iterdir()
                    if p.name.endswith((".whl", ".tar.gz"))
                }
            )
        if outputs[0] != outputs[1] or len(outputs[0]) != 2:
            raise ValueError("non_reproducible_build")
        destination = ROOT / "release-dist"
        destination.mkdir(exist_ok=True)
        if any(destination.iterdir()):
            raise ValueError("release_directory_not_empty")
        for name, raw in outputs[0].items():
            (destination / name).write_bytes(raw)
        (destination / "SHA256SUMS").write_text(
            "".join(
                hashlib.sha256(raw).hexdigest() + "  " + name + "\n"
                for name, raw in sorted(outputs[0].items())
            )
        )
        shutil.copyfile(notes, destination / "NOTES.md")


if __name__ == "__main__":
    main()
