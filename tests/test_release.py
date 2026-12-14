"""Publicação valida origem e integridade antes de criar refs ou releases."""

import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]


def module():
    spec = importlib.util.spec_from_file_location("publisher", ROOT / "scripts/publish_release.py")
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


@pytest.mark.parametrize("fault", ["none", "branch", "immutable", "checksum", "missing", "name"])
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
    names = ["secforge_pipelines-0.1.0-py3-none-any.whl", "secforge_pipelines-0.1.0.tar.gz"]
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
        if args[-1].endswith("releases/tags/v0.1.0"):
            return json.dumps(
                {
                    "immutable": True,
                    "html_url": "https://github.com/Cosmess/secforge-pipelines/releases/tag/v0.1.0",
                }
            )
        return "{}"

    monkeypatch.setattr(publisher, "gh", gh)
    if fault == "none":
        publisher.main()
        assert any("ref=refs/tags/v0.1.0" in call for call in calls)
        assert any("create" in call for call in calls)
    else:
        with pytest.raises(ValueError):
            publisher.main()
        assert not any("create" in call or "ref=refs/tags/v0.1.0" in call for call in calls)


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
