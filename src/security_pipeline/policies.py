"""Gate puro e determinístico. Nunca confia no status de gate recebido."""

from collections import Counter
from datetime import datetime

from security_pipeline.config import policy_reference
from security_pipeline.models import Gate, Policy, Report

EXIT_CODES = {"pass": 0, "fail": 1, "error": 2, "incomplete": 3}


def evaluate(report: Report, policy: Policy, now: datetime) -> Gate:
    if now.tzinfo is None:
        raise ValueError("timezone_required")
    if report.policy != policy_reference(policy):
        return Gate(status="error", reasons=["policy_digest_mismatch"], exceptions_applied=[])
    scanners = {s.id: s for s in report.scanners}
    counts = Counter(f.scanner_id for f in report.findings)
    fingerprints = [f.fingerprint for f in report.findings]
    if (
        len(scanners) != len(report.scanners)
        or len(set(fingerprints)) != len(fingerprints)
        or any(f.scanner_id not in scanners for f in report.findings)
        or any(s.findings_count != counts[s.id] for s in report.scanners)
    ):
        return Gate(status="error", reasons=["report_inconsistent"], exceptions_applied=[])
    missing = [
        name
        for name in policy.required_scanners
        if name not in scanners or scanners[name].status != "completed"
    ]
    missing.extend(
        s.id
        for s in report.scanners
        if s.required and s.status != "completed" and s.id not in missing
    )
    missing.extend(
        name
        for name in report.requested_scanners
        if (name not in scanners or scanners[name].status != "completed") and name not in missing
    )
    if missing:
        return Gate(
            status="incomplete",
            reasons=["required_scanner_incomplete:" + name for name in missing],
            exceptions_applied=[],
        )
    applied: set[str] = set()
    active = []
    for finding in report.findings:
        matching = [
            item
            for item in policy.exceptions
            if item.fingerprint == finding.fingerprint
            and item.policy_id == policy.id
            and datetime.fromisoformat(item.expires_at) > now
        ]
        if matching:
            applied.update(item.id for item in matching)
        else:
            active.append(finding)
    severity_counts: Counter[str] = Counter(f.severity for f in active)
    reasons = [
        "threshold_exceeded:" + severity
        for severity, limit in policy.thresholds.model_dump().items()
        if limit is not None and severity_counts[severity] > limit
    ]
    if any(f.category == "secret" for f in active):
        reasons.append("secret_detected")
    return Gate(
        status="fail" if reasons else "pass", reasons=reasons, exceptions_applied=sorted(applied)
    )
