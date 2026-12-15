"""Parser com saída real do ZAP, fail-closed e instalador estrito, sem executar Java."""

import hashlib
import importlib.util
import io
import json
import sys
import tarfile
from pathlib import Path

import pytest

from security_pipeline import zap
from security_pipeline.cli import main
from security_pipeline.execution import Tool

ROOT = Path(__file__).parents[1]
TARGET = "http://127.0.0.1:38569"
FIXTURES = ROOT / "tests/fixtures/zap"


def real():
    return json.loads((FIXTURES / "vulnerable-real.json").read_text())


def parse(data):
    return zap.parse_findings(json.dumps(data).encode(), data["site"][0]["@name"])


def test_real_report_maps_catalog_and_severity():
    findings = parse(real())
    by_rule = {}
    for finding in findings:
        by_rule.setdefault(finding.rule_id, finding)
    assert {"zap-10038", "zap-10020", "zap-10010", "zap-10054", "zap-10021"} <= set(by_rule)
    assert by_rule["zap-10020"].severity == "medium"
    assert by_rule["zap-10010"].severity == "low"
    assert all(f.category == "dast" and f.scanner_id == "zap" for f in findings)
    raw = "".join(f.model_dump_json() for f in findings)
    assert "127.0.0.1" not in raw and "session=lab" not in raw
    assert parse(real()) == findings


def test_unknown_plugin_gets_generic_title_not_zap_text():
    data = real()
    data["site"][0]["alerts"][0]["pluginid"] = "99999"
    data["site"][0]["alerts"][0]["name"] = "SENTINEL_NEVER_PUBLISH"
    findings = parse(data)
    assert any(f.rule_id == "zap-99999" and "plugin 99999" in f.title for f in findings)
    assert "SENTINEL" not in "".join(f.model_dump_json() for f in findings)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d["site"].append(d["site"][0]),
        lambda d: d["site"][0].update({"@name": "http://example.com"}),
        lambda d: d["site"][0].update(alerts=None),
        lambda d: d["site"][0]["alerts"][0].update(pluginid="abc"),
        lambda d: d["site"][0]["alerts"][0].update(riskcode="9"),
        lambda d: d["site"][0]["alerts"][0]["instances"][0].update(uri="http://evil.example/"),
        lambda d: d.pop("site"),
    ],
)
def test_unexpected_reports_rejected(mutate):
    data = real()
    mutate(data)
    with pytest.raises((ValueError, KeyError, TypeError)):
        zap.parse_findings(json.dumps(data).encode(), TARGET)


def test_empty_site_list_is_valid_no_findings():
    data = real()
    data["site"] = []
    assert zap.parse_findings(json.dumps(data).encode(), TARGET) == []


@pytest.mark.parametrize("raw", [b"{", b"null", b"[]"])
def test_invalid_json_rejected(raw):
    with pytest.raises((ValueError, KeyError, TypeError)):
        zap.parse_findings(raw, TARGET)


def trusted(tmp_path):
    jar = tmp_path / "bin" / "zap.jar"
    jar.parent.mkdir()
    jar.write_bytes(b"jar")
    java = tmp_path / "bin" / "java"
    java.write_text("#!/bin/sh\n")
    return jar, java, Tool(path=str(jar), sha256="sha256:" + hashlib.sha256(b"jar").hexdigest())


@pytest.mark.parametrize(
    "execution,expected",
    [
        ("vulnerable", "fail"),
        ("clean", "pass"),
        ("no-request", "incomplete"),
        ("timeout", "incomplete"),
        ("no-success", "incomplete"),
        ("bad-exit", "incomplete"),
        ("version", "incomplete"),
        ("java", "incomplete"),
        ("unexpected", "incomplete"),
    ],
)
def test_runner_and_cli(tmp_path, monkeypatch, execution, expected):
    jar, java, tool = trusted(tmp_path)
    holder = {}

    def capture(args, cwd, home, timeout, **kwargs):
        if "-version" in args and args[1] != "-jar":
            text = b'openjdk version "8.0"' if execution == "java" else b'openjdk version "17.0.1"'
            return "completed", 0, text
        if "-version" in args:
            return "completed", 0, b"9.9.9" if execution == "version" else b"2.17.1\n"
        assert "-cmd" in args and "-silent" in args and "-autorun" in args
        plan = Path(args[args.index("-autorun") + 1]).read_text()
        assert "activeScan" not in plan and "127.0.0.1" in plan
        target = plan.split('"')[1].removesuffix("/")
        if execution == "timeout":
            return "timeout", -9, b""
        if execution == "bad-exit":
            return "completed", 1, b"Automation plan succeeded"
        report = Path(plan.split('reportDir: "')[1].split('"')[0]) / "zap-report.json"
        data = real()
        data["site"][0]["@name"] = target
        for alert in data["site"][0]["alerts"]:
            for instance in alert["instances"]:
                instance["uri"] = target + "/" + instance["uri"].rsplit("/", 1)[1]
        if execution == "clean":
            data["site"][0]["alerts"] = []
        report.write_text(json.dumps(data))
        from urllib.request import urlopen

        if execution != "no-request":
            urlopen(target + "/", timeout=2).read()  # noqa: S310 — loopback do teste
        if execution == "unexpected":
            try:
                urlopen(target + "/admin", timeout=2)  # noqa: S310
            except OSError:
                pass
        holder["target"] = target
        return "completed", 0, b"" if execution == "no-success" else b"Automation plan succeeded!"

    monkeypatch.setattr(zap, "capture", capture)
    output = tmp_path / "out"
    report = zap.run_lab(tool, java, output, "safe")
    assert report.gate.status == expected
    assert "127.0.0.1" not in (output / "report.json").read_text()
    command = [
        "zap-lab", "--binary", str(jar), "--binary-sha256", tool.sha256,
        "--java", str(java), "--output", str(output),
    ]  # fmt: skip
    assert main(command) == {"pass": 0, "fail": 1, "incomplete": 3}[expected]


def test_lab_server_headers_by_mode():
    from urllib.request import urlopen

    for mode, secured in (("safe", True), ("vulnerable", False)):
        with zap.LabServer(mode) as server:
            import threading

            threading.Thread(target=server.serve_forever, daemon=True).start()
            url = f"http://127.0.0.1:{server.server_address[1]}"
            with urlopen(url + "/", timeout=2) as response:  # noqa: S310
                headers = response.headers
                assert ("Content-Security-Policy" in headers) is secured
                assert ("Set-Cookie" in headers) is (not secured)
            server.shutdown()


def test_rejects_modes_and_untrusted_inputs(tmp_path):
    jar, java, tool = trusted(tmp_path)
    with pytest.raises(ValueError):
        zap.run_lab(tool, java, tmp_path / "x", "arbitrary")
    bad = Tool(path=str(jar), sha256="sha256:" + "0" * 64)
    assert zap.run_lab(bad, java, tmp_path / "bad").gate.status == "incomplete"
    relative = zap.run_lab(tool, Path("java"), tmp_path / "rel")
    assert relative.gate.status == "incomplete"
    with pytest.raises(SystemExit):
        main(["zap-lab", "--target", "https://example.com"])


def load_bootstrap():
    spec = importlib.util.spec_from_file_location("bootstrap_zap", ROOT / "scripts/ci_bootstrap.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def build_tar(entries):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w:gz") as stream:
        for name, kind, data in entries:
            info = tarfile.TarInfo(name)
            if kind == "dir":
                info.type = tarfile.DIRTYPE
                stream.addfile(info)
            elif kind == "sym":
                info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
                stream.addfile(info)
            else:
                info.size = len(data)
                stream.addfile(info, io.BytesIO(data))
    return raw.getvalue()


@pytest.mark.parametrize("scenario", ["valid", "digest", "symlink", "traversal", "missing", "big"])
def test_zap_installer_is_strict(tmp_path, monkeypatch, scenario):
    module = load_bootstrap()
    entries = [("Z", "dir", b""), ("Z/zap.jar", "file", b"jar-bytes")]
    if scenario == "symlink":
        entries.append(("Z/link", "sym", b""))
    if scenario == "traversal":
        entries.append(("../escape", "file", b"x"))
    if scenario == "missing":
        entries = [("Z", "dir", b"")]
    payload = build_tar(entries)
    central = tmp_path / "central"
    (central / "tools").mkdir(parents=True)
    item = {
        "url": "https://github.com/fixed-release",
        "sha256": "0" * 64 if scenario == "digest" else hashlib.sha256(payload).hexdigest(),
        "member": "Z/zap.jar",
    }
    (central / "tools/scanners-linux.json").write_text(json.dumps({"zap": item}))
    monkeypatch.setattr(module, "ROOT", central)
    monkeypatch.setattr(module.urllib.request, "urlopen", lambda *a, **k: io.BytesIO(payload))
    if scenario == "big":
        monkeypatch.setattr(module, "MAX_ZAP_BYTES", 10)
    destination = tmp_path / "installed"
    destination.mkdir()
    if scenario == "valid":
        assert module.install("zap", destination).read_bytes() == b"jar-bytes"
        assert not (destination / "zap.tar.gz").exists()
    else:
        with pytest.raises(ValueError):
            module.install("zap", destination)
        assert not (destination / "zap.tar.gz").exists()
        assert not (tmp_path / "escape").exists()


def test_manifest_matches_integrity():
    manifest = json.loads((ROOT / "tools/scanners-linux.json").read_text())["zap"]
    integrity = {
        item["archive"]: item["sha256"]
        for item in json.loads((ROOT / "tools/zap-integrity.json").read_text())
    }
    assert integrity[manifest["url"].rsplit("/", 1)[1]] == manifest["sha256"]
    assert "v2.17.1" in manifest["url"] and sys.version_info >= (3, 12)


@pytest.mark.parametrize("name,status,findings", [("safe", "pass", 0), ("negative", "fail", 11)])
def test_real_remote_evidence_validates_contract(name, status, findings):
    from jsonschema import Draft202012Validator, FormatChecker

    from security_pipeline.models import Report

    raw = (ROOT / f"docs/evidence/m4-zap-{name}.json").read_bytes()
    report = Report.model_validate_json(raw)
    assert report.source.provider == "github_actions"
    assert report.gate.status == status and len(report.findings) == findings
    assert report.scanners[0].id == "zap" and report.scanners[0].status == "completed"
    assert "127.0.0.1" not in raw.decode()
    schema = json.loads((ROOT / "schemas/report.v1.schema.json").read_text())
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(json.loads(raw))
