"""Checksums, argumentos de verificação e restrições do workflow de atestação."""

import hashlib
import json
import re
import stat
from pathlib import Path

import pytest
import yaml

from security_pipeline import provenance
from security_pipeline.cli import main
from security_pipeline.provenance import ProvenanceError

ROOT = Path(__file__).parents[1]
WHEEL = "secforge_pipelines-0.2.0-py3-none-any.whl"
SDIST = "secforge_pipelines-0.2.0.tar.gz"
REPO = "Cosmess/secforge-pipelines"


def make_dist(tmp_path, notes=True):
    dist = tmp_path / "dist"
    dist.mkdir()
    lines = []
    for name, data in ((WHEEL, b"wheel-bytes"), (SDIST, b"sdist-bytes")):
        (dist / name).write_bytes(data)
        lines.append(hashlib.sha256(data).hexdigest() + "  " + name + "\n")
    (dist / "SHA256SUMS").write_text("".join(sorted(lines, key=lambda x: x.split("  ")[1])))
    if notes:
        (dist / "NOTES.md").write_text("notas")
    return dist


def fake_gh(tmp_path, exit_code=0):
    log = tmp_path / "calls.log"
    script = tmp_path / "bin" / "gh"
    script.parent.mkdir()
    script.write_text(f'#!/bin/sh\necho "$@" >> {log}\nexit {exit_code}\n')
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return script, log


def test_checksums_accept_valid_distribution(tmp_path):
    assert set(provenance.verify_checksums(make_dist(tmp_path))) == {WHEEL, SDIST}


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: (d / WHEEL).write_bytes(b"tampered"),
        lambda d: (d / "extra.txt").write_text("x"),
        lambda d: (d / SDIST).unlink(),
        lambda d: (d / "SHA256SUMS").unlink(),
        lambda d: (d / "SHA256SUMS").write_text("zz  " + WHEEL + "\n"),
        lambda d: (d / "SHA256SUMS").write_text(
            "0" * 64 + "  " + WHEEL + "\n" + "0" * 64 + "  " + WHEEL + "\n"
        ),
        lambda d: (d / "SHA256SUMS").write_text("0" * 64 + "  ../" + WHEEL + "\n"),
        lambda d: (d / "SHA256SUMS").write_text("0" * 64 + "  " + WHEEL + "\n"),
        lambda d: ((d / "NOTES.md").unlink(), (d / "NOTES.md").symlink_to("/etc/hosts")),
    ],
)
def test_checksums_reject_tampering(tmp_path, mutate):
    dist = make_dist(tmp_path)
    mutate(dist)
    with pytest.raises(ProvenanceError):
        provenance.verify_checksums(dist)


def test_verification_enforces_identity_flags(tmp_path):
    dist = make_dist(tmp_path)
    gh, log = fake_gh(tmp_path)
    sha = "a" * 40
    names = provenance.verify_provenance(dist, REPO, gh, source_digest=sha)
    assert names == sorted([WHEEL, SDIST])
    calls = log.read_text().splitlines()
    assert len(calls) == 2
    for call in calls:
        assert call.startswith("attestation verify ")
        assert f"--repo {REPO}" in call
        assert f"--signer-workflow {REPO}/.github/workflows/provenance.yml" in call
        assert "--source-ref refs/heads/main" in call
        assert "--predicate-type https://slsa.dev/provenance/v1" in call
        assert "--deny-self-hosted-runners" in call
        assert f"--source-digest {sha}" in call


def test_checksum_failure_never_reaches_gh(tmp_path):
    dist = make_dist(tmp_path)
    (dist / WHEEL).write_bytes(b"tampered")
    gh, log = fake_gh(tmp_path)
    with pytest.raises(ProvenanceError):
        provenance.verify_provenance(dist, REPO, gh)
    assert not log.exists()


def test_failed_attestation_is_not_verified(tmp_path):
    dist = make_dist(tmp_path)
    gh, _ = fake_gh(tmp_path, exit_code=1)
    with pytest.raises(ProvenanceError, match="attestation_verification_failed"):
        provenance.verify_provenance(dist, REPO, gh)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"repository": "no-slash"},
        {"repository": "a/b;rm"},
        {"source_digest": "xyz"},
        {"timeout": 0},
    ],
)
def test_invalid_inputs_rejected(tmp_path, kwargs):
    dist = make_dist(tmp_path)
    gh, _ = fake_gh(tmp_path)
    arguments = {"repository": REPO, "source_digest": None, "timeout": 30} | kwargs
    with pytest.raises(ValueError):
        provenance.verify_provenance(
            dist,
            arguments["repository"],
            gh,
            source_digest=arguments["source_digest"],
            timeout=arguments["timeout"],
        )


def test_untrusted_or_missing_gh_rejected(tmp_path):
    dist = make_dist(tmp_path)
    with pytest.raises(ValueError):
        provenance.verify_provenance(dist, REPO, Path("relative/gh"))
    inside = dist / "gh"
    inside.write_text("#!/bin/sh\nexit 0\n")
    with pytest.raises(ValueError):
        provenance.verify_provenance(dist, REPO, inside)
    with pytest.raises(ValueError):
        provenance.verify_provenance(dist, REPO, tmp_path / "missing")


def test_cli_exit_codes(tmp_path, capsys):
    dist = make_dist(tmp_path)
    gh, _ = fake_gh(tmp_path)
    base = ["verify-release", "--dist", str(dist), "--repo", REPO, "--gh", str(gh)]
    assert main(base) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "verified"
    (dist / WHEEL).write_bytes(b"tampered")
    assert main(base) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "unverified"
    assert main(["verify-release", "--dist", str(dist), "--repo", "bad", "--gh", str(gh)]) == 2


def test_unavailable_gh_is_unverified_not_error(tmp_path):
    dist = make_dist(tmp_path)
    broken = tmp_path / "bin" / "gh"
    broken.parent.mkdir()
    broken.write_text("not executable")
    with pytest.raises(ProvenanceError):
        provenance.verify_provenance(dist, REPO, broken)


def test_provenance_workflow_least_privilege():
    text = (ROOT / ".github/workflows/provenance.yml").read_text()
    data = yaml.safe_load(text)
    assert set(data["on"]) == {"workflow_dispatch", "workflow_call"}
    assert data["permissions"] == {"contents": "read"}
    job = data["jobs"]["attest"]
    assert job["permissions"] == {"contents": "read", "id-token": "write", "attestations": "write"}
    assert "refs/heads/main" in job["if"] and "Cosmess/secforge-pipelines" in job["if"]
    assert "secrets" not in text and "pull_request" not in text
    attest = [s for s in job["steps"] if "attest-build-provenance" in s.get("uses", "")]
    assert len(attest) == 1 and re.search(r"@[0-9a-f]{40}$", attest[0]["uses"])


def test_only_provenance_workflow_can_sign():
    for path in (ROOT / ".github/workflows").glob("*.yml"):
        if path.name not in {"provenance.yml", "release.yml"}:
            assert "id-token" not in path.read_text()
            assert "attestations" not in path.read_text()


def test_release_publishes_only_attested_and_verified_bytes():
    data = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())
    jobs = data["jobs"]
    assert jobs["attest"]["uses"] == "./.github/workflows/provenance.yml"
    assert jobs["attest"]["needs"] == "build" and jobs["publish"]["needs"] == "attest"
    assert jobs["publish"]["permissions"] == {"contents": "write"}
    assert "contents: write" not in str(jobs["attest"]["permissions"])
    steps = jobs["publish"]["steps"]
    names = [s["name"] for s in steps]
    verify = next(i for i, n in enumerate(names) if n.startswith("Verificar checksums"))
    publish = next(i for i, n in enumerate(names) if n.startswith("Publicar release"))
    assert verify < publish
    assert "verify-release" in steps[verify]["run"] and "--bundle" in steps[verify]["run"]
    assert steps[publish]["env"]["SECFORGE_DRY_RUN"] == "${{ inputs.dry-run }}"
    assert data["on"]["workflow_dispatch"]["inputs"]["dry-run"]["default"] is True
