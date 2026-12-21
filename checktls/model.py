"""Shared results, severity ordering and testssl.sh finding classification."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

GRADE_ORDER = {
    "F": 0,
    "T": 0,
    "M": 0,
    "E": 1,
    "D": 2,
    "C": 3,
    "B": 4,
    "A-": 5,
    "A": 6,
    "A+": 7,
}

SECURITY_SEVERITY_ORDER = {
    "OK": 0,
    "INFO": 1,
    "LOW": 2,
    "MEDIUM": 3,
    "HIGH": 4,
    "CRITICAL": 5,
}

# testssl.sh uses WARN for scanner diagnostics. It is deliberately not part
# of the security-severity scale and must not be compared with HIGH/CRITICAL.
KNOWN_SEVERITIES = set(SECURITY_SEVERITY_ORDER) | {"WARN"}

REVOCATION_CACHE_MAX_BYTES = 128 * 1024 * 1024

REVOCATION_GOOD = "GOOD"
REVOCATION_REVOKED = "REVOKED"
REVOCATION_UNKNOWN = "UNKNOWN"
REVOCATION_UNAVAILABLE = "UNAVAILABLE"
REVOCATION_NOT_PROVIDED = "NOT_PROVIDED"
REVOCATION_OFF = "OFF"


@dataclass
class RevocationResult:
    status: str = REVOCATION_OFF
    sources: list[str] = field(default_factory=list)
    details: list[str] = field(default_factory=list)
    revocation_time: str | None = None
    revocation_reason: str | None = None
    this_update: str | None = None
    next_update: str | None = None
    # The aggregate keeps one or more observations per method, including skipped methods.
    checks: dict[str, list[RevocationResult]] = field(default_factory=dict)
    available: bool | None = None
    uri: str | None = None


@dataclass
class RevocationCache:
    """Bound memory use while reusing CA certificates and CRLs in batch runs."""

    payloads: dict[str, bytes] = field(default_factory=dict)
    total_bytes: int = 0
    max_bytes: int = REVOCATION_CACHE_MAX_BYTES

    def get(self, url: str) -> bytes | None:
        return self.payloads.get(url)

    def put(self, url: str, payload: bytes) -> None:
        if url in self.payloads or self.total_bytes + len(payload) > self.max_bytes:
            return
        self.payloads[url] = payload
        self.total_bytes += len(payload)


@dataclass
class LocalResult:
    host: str
    port: int
    cname: str = "-"
    ping: bool = False
    dns: bool = False
    addresses: list[str] = field(default_factory=list)
    tcp: bool = False
    verified: bool = False
    date_valid: bool = False
    issuer: str = "-"
    common_name: str = "-"
    sans: list[str] = field(default_factory=list)
    not_before: str = "-"
    not_after: str = "-"
    days_left: int | None = None
    tls_version: str = "-"
    cipher: str = "-"
    http_detected: bool | None = None
    web: dict[str, list[dict]] = field(default_factory=dict)
    revocation: RevocationResult = field(default_factory=RevocationResult)
    errors: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Finding:
    identifier: str
    severity: str
    text: str
    section: str = ""
    cve: str = ""
    cwe: str = ""


@dataclass
class TestsslResult:
    mode: str
    grades: list[str] = field(default_factory=list)
    worst_grade: str = "-"
    findings: list[Finding] = field(default_factory=list)
    grade_reasons: list[str] = field(default_factory=list)
    grade_warnings: list[str] = field(default_factory=list)
    scan_error: str | None = None
    return_code: int | None = None
    raw_report: Any = None

    @property
    def security_findings(self) -> list[Finding]:
        return [finding for finding in self.findings if is_actionable_security_finding(finding)]

    @property
    def scanner_warnings(self) -> list[Finding]:
        return [
            finding
            for finding in self.findings
            if finding.severity == "WARN" and not is_benign_scanner_warning(finding)
        ]

    @property
    def ignored_scanner_warnings(self) -> list[Finding]:
        return [
            finding
            for finding in self.findings
            if finding.severity == "WARN" and is_benign_scanner_warning(finding)
        ]

    @property
    def worst_severity(self) -> str:
        findings = self.security_findings
        if not findings:
            return "-"
        return max(
            (finding.severity for finding in findings),
            key=lambda value: SECURITY_SEVERITY_ORDER.get(value, -1),
        )


@dataclass
class HostResult:
    local: LocalResult
    testssl: TestsslResult | None = None
    failures: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return not self.failures


@dataclass
class TestsslEngine:
    path: str
    source: str
    version: str = "-"
    commit: str = "-"
    branch: str = "-"
    repository: str = "-"
    updated: bool = False
    update_warning: str | None = None


class ScanError(RuntimeError):
    """Raised when the local testssl.sh scan cannot be completed."""


def is_benign_scanner_warning(finding: Finding) -> bool:
    """Ignore diagnostics which do not reduce normal HTTPS scan coverage."""
    identifier = finding.identifier.lower()
    text = finding.text.lower()
    return identifier == "engine_problem" and "gost" in text and "engine" in text


def is_placeholder_finding(finding: Finding) -> bool:
    """Filter section placeholders emitted by pretty JSON."""
    return finding.identifier.lower() == "security_headers" and finding.text.strip() in {
        "",
        "-",
        "--",
    }


def is_actionable_security_finding(finding: Finding) -> bool:
    return (
        finding.severity in SECURITY_SEVERITY_ORDER
        and finding.severity not in {"OK", "INFO"}
        and not is_placeholder_finding(finding)
        and finding.identifier != "overall_grade"
        and not finding.identifier.startswith("grade_cap_reason_")
        and not finding.identifier.startswith("grade_cap_warning_")
    )


def grade_meets_minimum(grade: str, minimum: str) -> bool:
    return GRADE_ORDER.get(grade, -1) >= GRADE_ORDER[minimum]


def severity_at_least(severity: str, threshold: str) -> bool:
    if severity not in SECURITY_SEVERITY_ORDER:
        return False
    return SECURITY_SEVERITY_ORDER[severity] >= SECURITY_SEVERITY_ORDER[threshold]


def finding_sort_key(finding: Finding) -> tuple[int, str, str]:
    return (
        -SECURITY_SEVERITY_ORDER.get(finding.severity, -1),
        finding.section,
        finding.identifier,
    )


def serialise_finding(finding: Finding) -> dict[str, str]:
    return asdict(finding)


def serialise_result(result: HostResult) -> dict[str, Any]:
    scan_payload: dict[str, Any] | None = None
    if result.testssl is not None:
        scan_payload = {
            "mode": result.testssl.mode,
            "grades": result.testssl.grades,
            "worst_grade": result.testssl.worst_grade,
            "worst_severity": result.testssl.worst_severity,
            "scanner_warnings": [
                serialise_finding(item) for item in result.testssl.scanner_warnings
            ],
            "ignored_scanner_warnings": [
                serialise_finding(item) for item in result.testssl.ignored_scanner_warnings
            ],
            "grade_reasons": result.testssl.grade_reasons,
            "grade_warnings": result.testssl.grade_warnings,
            "scan_error": result.testssl.scan_error,
            "return_code": result.testssl.return_code,
            "findings": [serialise_finding(item) for item in result.testssl.findings],
            "raw_report": result.testssl.raw_report,
        }

    return {
        "local": asdict(result.local),
        "testssl": scan_payload,
        "failures": result.failures,
        "warnings": result.warnings,
        "passed": result.passed,
    }
