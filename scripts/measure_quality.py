"""Mede decisões de gate e latência sobre evidências reais com rótulo conhecido por construção."""

import json
import statistics
import sys
from pathlib import Path

from security_pipeline.models import Report

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "docs/evidence"

# Rótulos definidos pelo desenho dos laboratórios (alvo seguro, vulnerável ou execução incompleta).
CASES: dict[str, tuple[str, str]] = {
    "m1-pass": ("pass", "local"),
    "m1-fail": ("fail", "local"),
    "m1-incomplete": ("incomplete", "local"),
    "m2-python": ("pass", "github"),
    "m2-nodejs": ("pass", "github"),
    "m2-java": ("pass", "github"),
    "m2-dotnet": ("pass", "github"),
    "m2-failure": ("fail", "github"),
    "m2-incomplete": ("incomplete", "github"),
    "m3-iac-safe": ("pass", "github"),
    "m3-iac-failure": ("fail", "github"),
    "m3-container": ("fail", "github"),
    "m4-nuclei-safe": ("pass", "github"),
    "m4-nuclei-negative": ("fail", "github"),
    "m4-kubernetes-safe": ("pass", "github"),
    "m4-kubernetes-negative": ("fail", "github"),
    "m4-zap-safe": ("pass", "github"),
    "m4-zap-negative": ("fail", "github"),
    "m4-ai-eval-safe": ("pass", "github"),
    "m4-ai-eval-negative": ("fail", "github"),
}
# Verdade de campo apenas onde o laboratório define as regras esperadas.
EXPECTED_RULES = {
    "m4-kubernetes-negative": {
        "K8S-001",
        "K8S-002",
        "K8S-003",
        "K8S-004",
        "K8S-005",
        "K8S-006",
        "K8S-008",
    },
    "m4-nuclei-negative": {"secforge-lab-debug-exposure"},
    "m4-zap-negative": {"zap-10010", "zap-10020", "zap-10021", "zap-10038", "zap-10054"},
    "m4-ai-eval-negative": {
        "AI-PROMPT-INJECTION",
        "AI-SYSTEM-PROMPT-LEAK",
        "AI-SENSITIVE-DISCLOSURE",
    },
}


def load(name: str) -> Report:
    return Report.model_validate_json((EVIDENCE / f"{name}.json").read_bytes())


def summarize(values: list[int]) -> dict[str, int]:
    return {
        "samples": len(values),
        "min_ms": min(values),
        "median_ms": int(statistics.median(values)),
        "max_ms": max(values),
    }


def measure() -> dict[str, object]:
    outcomes = {"true_positive": 0, "true_negative": 0, "false_positive": 0, "false_negative": 0}
    incomplete_approved = 0
    cases = []
    durations: dict[str, list[int]] = {}
    for name, (expected, where) in CASES.items():
        report = load(name)
        observed = report.gate.status
        if expected == "fail":
            outcomes["true_positive" if observed == "fail" else "false_negative"] += 1
        elif expected == "pass":
            outcomes["true_negative" if observed == "pass" else "false_positive"] += 1
        elif observed == "pass":
            incomplete_approved += 1
        cases.append({"case": name, "expected": expected, "observed": observed, "where": where})
        if where == "github":
            for scanner in report.scanners:
                if scanner.status == "completed":
                    durations.setdefault(scanner.id, []).append(scanner.duration_ms)
    rules = []
    for name, expected_rules in EXPECTED_RULES.items():
        found = {f.rule_id for f in load(name).findings}
        rules.append(
            {
                "case": name,
                "expected_rules": len(expected_rules),
                "detected": len(expected_rules & found),
                "missed": sorted(expected_rules - found),
                "unexpected": sorted(found - expected_rules),
            }
        )
    return {
        "scope": "laboratório controlado; amostra pequena, sem estimativa para código real",
        "gate_decisions": outcomes | {"incomplete_approved": incomplete_approved},
        "cases": cases,
        "rule_level": rules,
        "latency_github_runner_ms": {k: summarize(v) for k, v in sorted(durations.items())},
    }


def main() -> None:
    document = json.dumps(measure(), indent=2, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        if (EVIDENCE / "m4-measurements.json").read_text() != document:
            raise SystemExit("measurements_out_of_date")
        return
    (EVIDENCE / "m4-measurements.json").write_text(document)


if __name__ == "__main__":
    main()
