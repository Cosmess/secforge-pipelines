"""Contratos v1; validação estrutural não representa aprovação de segurança."""

from datetime import datetime
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field


def validate_calendar(value: str) -> str:
    datetime.fromisoformat(value)
    return value


Text = Annotated[str, Field(min_length=1, max_length=1024)]
Digest = Annotated[str, Field(pattern=r"^sha256:[0-9a-f]{64}$")]
Version = Annotated[str, Field(pattern=r"^[0-9]+\.[0-9]+\.[0-9]+$")]
Severity = Literal["critical", "high", "medium", "low", "info", "unknown"]
Count = Annotated[int, Field(ge=0)]
UtcTime = Annotated[
    str,
    Field(
        pattern=r"^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])T"
        r"([01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?Z$",
        json_schema_extra={"format": "date-time"},
    ),
    AfterValidator(validate_calendar),
]
RelativePath = Annotated[
    str,
    Field(
        max_length=4096,
        pattern=r"^(?:\.?[A-Za-z0-9_@-][A-Za-z0-9_@ .-]*)(/\.?[A-Za-z0-9_@-][A-Za-z0-9_@ .-]*)*$",
    ),
]


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Source(Contract):
    provider: Literal["github_actions", "local"]
    repository_id: Annotated[str, Field(pattern=r"^[0-9]+$")] | None
    repository: Text | None
    commit_sha: Annotated[str, Field(pattern=r"^[0-9a-f]{40}$")] | None
    ref: Text | None
    run_id: Annotated[str, Field(pattern=r"^[0-9]+$")] | None
    run_attempt: Annotated[int, Field(ge=1)] | None


class PolicyReference(Contract):
    id: Text
    version: Version
    digest: Digest


class Scanner(Contract):
    id: Text
    version: Text
    required: bool
    status: Literal["completed", "failed", "skipped", "not_applicable", "timeout"]
    duration_ms: Count
    findings_count: Count
    reason: Text | None = None
    engine: Literal["semgrep", "trivy", "gitleaks"] | None = None
    binary_digest: Digest | None = None
    rules_digest: Digest | None = None
    image_digest: Digest | None = None


class Location(Contract):
    path: RelativePath
    line: Annotated[int, Field(ge=1)] | None = None


class Finding(Contract):
    fingerprint: Digest
    scanner_id: Text
    category: Literal["sast", "sca", "secret", "container", "iac", "dast", "workflow", "ai_eval"]
    rule_id: Text
    title: Text
    severity: Severity
    cwe: list[Annotated[str, Field(pattern=r"^CWE-[0-9]+$")]]
    cve: list[Annotated[str, Field(pattern=r"^CVE-[0-9]{4}-[0-9]{4,}$")]]
    location: Location
    remediation: Text | None = None
    confidence: Literal["high", "medium", "low", "unknown"]


class Gate(Contract):
    status: Literal["pass", "fail", "incomplete", "error"]
    reasons: list[Text]
    exceptions_applied: list[Text]


class Report(Contract):
    schema_version: Literal["1.0.0"]
    report_id: Annotated[
        str, Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
    ]
    generated_at: UtcTime
    fingerprint_strategy_version: Literal["1.0.0"]
    source: Source
    policy: PolicyReference
    requested_scanners: list[Text]
    scanners: list[Scanner]
    findings: list[Finding]
    gate: Gate


class Thresholds(Contract):
    critical: Count
    high: Count
    medium: Count
    unknown: Count
    low: Count | None = None
    info: Count | None = None


class Secrets(Contract):
    block_on_detection: Literal[True]


class Execution(Contract):
    fail_on_required_scanner_error: Literal[True]


class PolicyException(Contract):
    id: Text
    fingerprint: Digest
    justification: Text
    owner: Text
    approved_by: Text
    approval_reference: Text
    expires_at: UtcTime
    ticket: Text
    policy_id: Text


class Policy(Contract):
    schema_version: Literal["1.0.0"]
    id: Text
    version: Version
    required_scanners: Annotated[list[Text], Field(min_length=1)]
    thresholds: Thresholds
    secrets: Secrets
    execution: Execution
    exceptions: list[PolicyException]
