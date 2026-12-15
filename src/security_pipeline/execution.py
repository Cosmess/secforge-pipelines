"""Processos sem shell, ambiente mínimo, limites de saída e timeout de grupo."""

import hashlib
import os
import selectors
import signal
import subprocess
import time
from pathlib import Path

from security_pipeline.adapters import VERSIONS, ScannerId
from security_pipeline.config import ASSETS
from security_pipeline.models import Contract, Digest, Text

MAX_RAW_BYTES = 8 * 1024 * 1024


class Tool(Contract):
    path: Text
    sha256: Digest


class Toolchain(Contract):
    semgrep: Tool
    sca: Tool
    gitleaks: Tool


def verify_tool(tool: Tool, repo: Path) -> Path:
    path = Path(tool.path)
    if not path.is_absolute() or path.resolve().is_relative_to(repo.resolve()):
        raise ValueError("untrusted_tool_path")
    with path.open("rb") as stream:
        digest = "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()
    if digest != tool.sha256:
        raise ValueError("tool_digest_mismatch")
    return path.resolve()


def capture(
    args: list[str],
    cwd: Path,
    home: Path,
    timeout: float,
    *,
    merge_stderr: bool = False,
) -> tuple[str, int, bytes]:
    if not 0 < timeout <= 300:
        raise ValueError("invalid_timeout")
    env = {
        "PATH": os.defpath,
        "HOME": str(home),
        "LANG": "C.UTF-8",
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
    }
    # stdout contém dados sensíveis; stderr é descartado, nunca publicado.
    with subprocess.Popen(  # noqa: S603
        args,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT if merge_stderr else subprocess.DEVNULL,
        start_new_session=True,
    ) as process:
        if process.stdout is None:
            raise RuntimeError("missing_pipe")
        result = bytearray()
        status = "completed"
        started = time.monotonic()
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while selector.get_map():
                if time.monotonic() - started >= timeout:
                    status = "timeout"
                    break
                for key, _ in selector.select(timeout=0.05):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        selector.unregister(key.fd)
                    else:
                        result.extend(chunk)
                if len(result) > MAX_RAW_BYTES:
                    status = "failed"
                    break
        if status != "completed":
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            return status, process.returncode, b""
        try:
            process.wait(timeout=max(0.01, timeout - (time.monotonic() - started)))
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            return "timeout", process.returncode, b""
        return status, process.returncode, bytes(result)


def command(scanner: ScannerId, executable: Path) -> list[str]:
    if scanner == "semgrep":
        return [
            str(executable),
            "scan",
            "--config",
            str(ASSETS / "semgrep.yml"),
            "--json",
            "--error",
            "--metrics=off",
            "--disable-version-check",
            "--no-git-ignore",
            "--disable-nosem",
            "--max-target-bytes=2097152",
            ".",
        ]
    if scanner == "gitleaks":
        return [
            str(executable),
            "dir",
            "--config",
            str(ASSETS / "gitleaks.toml"),
            "--gitleaks-ignore-path",
            str(ASSETS / "empty.ignore"),
            "--redact=100",
            "--report-format=json",
            "--report-path=-",
            "--exit-code=1",
            "--ignore-gitleaks-allow",
            ".",
        ]
    return [
        str(executable),
        "fs",
        "--config",
        str(ASSETS / "trivy.yml"),
        "--ignorefile",
        str(ASSETS / "empty.ignore"),
        "--scanners=vuln",
        "--format=json",
        "--exit-code=1",
        "--disable-telemetry",
        "--offline-scan",
        ".",
    ]


def version_args(scanner: ScannerId, executable: Path) -> list[str]:
    return [str(executable), "version" if scanner == "gitleaks" else "--version"]


def check_version(scanner: ScannerId, raw: bytes) -> bool:
    return VERSIONS[scanner] in raw.decode("utf-8", errors="replace").split()
