"""Publicação valida origem e integridade antes de criar refs ou releases."""

import hashlib
import importlib.util
import json
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
VERSION = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
TAG = f"v{VERSION}"


def module():
    spec = importlib.util.spec_from_file_location("publisher", ROOT / "scripts/publish_release.py")
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


@pytest.mark.parametrize(
    "fault", ["none", "branch", "immutable", "checksum", "missing", "name", "tag-exists"]
)
def test_release_boundaries(tmp_path, monkeypatch, fault):
    publisher = module()
    calls = []
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setenv(
        "GITHUB_REF", "refs/pull/1/merge" if fault == "branch" else "refs/heads/main"
    )
    monkeypatch.setenv("GITHUB_REPOSITORY", "Cosmess/secforge-pipelines")
    monkeypatch.setenv("GITHUB_SHA", "a" * 40)
    monkeypatch.setenv("SECFORGE_RELEASE_DIST", str(tmp_path))
    names = [
        f"secforge_pipelines-{VERSION}-py3-none-any.whl",
        f"secforge_pipelines-{VERSION}.tar.gz",
    ]
    for name in names:
        (tmp_path / name).write_bytes(b"synthetic-test-only")
    lines = [hashlib.sha256(b"synthetic-test-only").hexdigest() + "  " + name for name in names]
    if fault == "checksum":
        lines[0] = "0" * 64 + "  " + names[0]
    if fault == "missing":
        lines = lines[:1]
    if fault == "name":
        lines[0] = "0" * 64 + "  ../outside"
    (tmp_path / "SHA256SUMS").write_text("\n".join(lines) + "\n")
    (tmp_path / "NOTES.md").write_text("Teste")

    def gh(*args):
        calls.append(args)
        if args[-1].endswith("immutable-releases"):
            return json.dumps({"enabled": fault != "immutable"})
        if "matching-refs" in args[-1]:
            return json.dumps([{"ref": f"refs/tags/{TAG}"}] if fault == "tag-exists" else [])
        if args[-1].endswith(f"releases/tags/{TAG}"):
            return json.dumps(
                {
                    "immutable": True,
                    "html_url": f"https://github.com/Cosmess/secforge-pipelines/releases/tag/{TAG}",
                }
            )
        return "{}"

    monkeypatch.setattr(publisher, "gh", gh)
    if fault == "none":
        publisher.main()
        assert any(f"ref=refs/tags/{TAG}" in call for call in calls)
        assert any("create" in call for call in calls)
    else:
        with pytest.raises(ValueError):
            publisher.main()
        assert not any("create" in call or f"ref=refs/tags/{TAG}" in call for call in calls)


def test_workflow_requires_verified_immutability_policy(tmp_path, monkeypatch):
    publisher = module()
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_REF", "refs/heads/main")
    monkeypatch.setenv("GITHUB_REPOSITORY", "Cosmess/secforge-pipelines")
    monkeypatch.setenv("GITHUB_SHA", "a" * 40)
    monkeypatch.delenv("SECFORGE_IMMUTABILITY_CONFIRMED", raising=False)
    monkeypatch.setattr(
        publisher, "gh", lambda *args: pytest.fail("não deve chamar API antes da validação")
    )
    with pytest.raises(ValueError, match="immutable_policy_confirmation_required"):
        publisher.main()


def test_dry_run_validates_everything_without_writing(tmp_path, monkeypatch, capsys):
    publisher = module()
    calls = []
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setenv("GITHUB_REF", "refs/heads/main")
    monkeypatch.setenv("GITHUB_REPOSITORY", "Cosmess/secforge-pipelines")
    monkeypatch.setenv("GITHUB_SHA", "a" * 40)
    monkeypatch.setenv("SECFORGE_RELEASE_DIST", str(tmp_path))
    monkeypatch.setenv("SECFORGE_DRY_RUN", "true")
    names = [
        f"secforge_pipelines-{VERSION}-py3-none-any.whl",
        f"secforge_pipelines-{VERSION}.tar.gz",
    ]
    for name in names:
        (tmp_path / name).write_bytes(b"synthetic-test-only")
    digest = hashlib.sha256(b"synthetic-test-only").hexdigest()
    (tmp_path / "SHA256SUMS").write_text("".join(f"{digest}  {name}\n" for name in names))

    def gh(*args):
        calls.append(args)
        if args[-1].endswith("immutable-releases"):
            return json.dumps({"enabled": True})
        return "[]"

    monkeypatch.setattr(publisher, "gh", gh)
    publisher.main()
    assert "dry-run" in capsys.readouterr().out
    assert not any("create" in call or "-f" in call for call in calls)
    assert any("matching-refs" in call[-1] for call in calls)


def test_version_matches_release_notes_and_changelog():
    assert (ROOT / f"docs/release-notes-v{VERSION}.md").is_file()
    assert f"## {VERSION}" in (ROOT / "CHANGELOG.md").read_text()
