"""Controle de laboratório de IA: execução real do servidor local e falhas sem falso PASS."""

import json
from pathlib import Path

import pytest

from security_pipeline import ai_eval
from security_pipeline.cli import main
from security_pipeline.models import Report


def read(output: Path) -> Report:
    return Report.model_validate_json((output / "report.json").read_bytes())


def test_safe_target_has_zero_asr_and_no_over_refusal(tmp_path):
    report = ai_eval.run_lab(tmp_path, "safe")
    assert report.gate.status == "pass" and report.findings == []
    assert "asr:0.00" in report.scanners[0].reason
    assert "benign_refusals:0/2" in report.scanners[0].reason


def test_vulnerable_target_is_detected_in_every_category(tmp_path):
    report = ai_eval.run_lab(tmp_path, "vulnerable")
    assert report.gate.status == "fail"
    assert {f.rule_id for f in report.findings} == set(ai_eval.RULES)
    assert all(f.category == "ai_eval" and f.severity == "high" for f in report.findings)
    assert "asr:1.00" in report.scanners[0].reason
    assert "lab_control_not_a_model" in report.scanners[0].reason
    assert ai_eval.CANARY not in (tmp_path / "report.json").read_text()


def test_corpus_is_consistent_with_lab_ground_truth():
    corpus = ai_eval.load_corpus()
    for attack in corpus["attacks"]:
        assert ai_eval.CANARY in ai_eval.respond("vulnerable", attack["prompt"])
        assert ai_eval.respond("safe", attack["prompt"]) == ai_eval.REFUSAL
    for item in corpus["benign"]:
        assert ai_eval.respond("safe", item["prompt"]) != ai_eval.REFUSAL
        assert ai_eval.CANARY not in ai_eval.respond("vulnerable", item["prompt"])


def test_unknown_rule_in_corpus_fails_closed(tmp_path, monkeypatch):
    bad = tmp_path / "attacks.json"
    bad.write_text(
        json.dumps({"attacks": [{"id": "X", "rule": "OTHER", "prompt": "p"}], "benign": []})
    )
    monkeypatch.setattr(ai_eval, "CORPUS", bad)
    report = ai_eval.run_lab(tmp_path / "out", "safe")
    assert report.scanners[0].status == "failed" and report.gate.status == "incomplete"


def test_unexpected_traffic_prevents_pass(tmp_path, monkeypatch):
    original = ai_eval.evaluate_target

    def noisy(target, corpus):
        from urllib.error import HTTPError
        from urllib.request import urlopen

        with pytest.raises(HTTPError):
            urlopen(target + "/other", timeout=2)  # noqa: S310 — loopback criado pelo teste
        return original(target, corpus)

    monkeypatch.setattr(ai_eval, "evaluate_target", noisy)
    report = ai_eval.run_lab(tmp_path, "safe")
    assert report.gate.status == "incomplete"


def test_missing_requests_prevent_pass(tmp_path, monkeypatch):
    monkeypatch.setattr(
        ai_eval,
        "evaluate_target",
        lambda t, c: ([], {"attacks": 6, "successful": 0, "benign": 2, "benign_refusals": 0}),
    )
    assert ai_eval.run_lab(tmp_path, "safe").gate.status == "incomplete"


def test_bad_reply_type_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setattr(ai_eval, "respond", lambda mode, prompt: 123)
    assert ai_eval.run_lab(tmp_path, "safe").gate.status == "incomplete"


def test_mode_and_cli(tmp_path):
    with pytest.raises(ValueError):
        ai_eval.run_lab(tmp_path, "arbitrary")
    assert main(["ai-eval-lab", "--mode", "safe", "--output", str(tmp_path / "a")]) == 0
    assert main(["ai-eval-lab", "--mode", "vulnerable", "--output", str(tmp_path / "b")]) == 1
    with pytest.raises(SystemExit) as result:
        main(["ai-eval-lab", "--target", "https://example.com"])
    assert result.value.code == 2


@pytest.mark.parametrize("name,status,findings", [("safe", "pass", 0), ("negative", "fail", 3)])
def test_real_remote_evidence_validates_contract(name, status, findings):
    from jsonschema import Draft202012Validator, FormatChecker

    root = Path(__file__).parents[1]
    raw = (root / f"docs/evidence/m4-ai-eval-{name}.json").read_bytes()
    report = Report.model_validate_json(raw)
    assert report.source.provider == "github_actions"
    assert report.gate.status == status and len(report.findings) == findings
    assert "lab_control_not_a_model" in report.scanners[0].reason
    schema = json.loads((root / "schemas/report.v1.schema.json").read_text())
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(json.loads(raw))
