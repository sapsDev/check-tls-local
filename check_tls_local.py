#!/usr/bin/env python3
"""Fast, local TLS configuration checks with SSL-Labs-like grading.

The script keeps the original reachability and certificate checks and uses
`testssl.sh` as the local TLS scan engine. No SSL Labs API is used and no scan
result is sent to a third party.

By default, the leaf certificate is also checked against the issuing CA's
signed CRL and/or a signed OCSP response. CRL retrieval does not disclose the
checked certificate; a direct OCSP request necessarily discloses its issuer
and serial number to the CA. Use --revocation off to disable these requests.

Unless --testssl is supplied, the script maintains a versioned checkout of the
official testssl.sh 3.3dev branch in the user's cache. It checks for updates on
every invocation, validates a new checkout, and activates it atomically.

Version 2.4 adds active per-address PQC KEX capability checks for TLS and
optional SSH. The default PQC policy requires a demonstrated ML-KEM handshake;
--pqc report preserves legacy grading-only exit semantics. PQC authentication
is reported separately and is not included in the KEX policy.

Two scan modes are available:

* rating: run only the checks required for the SSL-Labs-like grade
* full:   run the complete testssl.sh default scan, including client simulation

Version 2.5 combines TLS and PQC results in one color-aware security overview,
with per-address cryptographic details and compact findings. Use --raw-details
for original diagnostics; --details none prints only the overview.
Version 2.5.2 adds bright yellow for warnings, blue for information and
inconclusive results, and retains vivid green/red and explicit ASCII markers.
The legend appears before the overview; light/ANSI palettes remain available.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

SCRIPT_VERSION = "2.5.2"
DEFAULT_USER_AGENT = f"check_tls_local/{SCRIPT_VERSION}"

try:
    import fcntl
except ImportError:  # pragma: no cover - Unix is the primary target.
    fcntl = None

try:
    from tabulate import tabulate
except ImportError:
    print("Please install tabulate: python3 -m pip install tabulate", file=sys.stderr)
    raise SystemExit(2)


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

DEFAULT_TESTSSL_PATHS = (
    "/opt/testssl.sh/testssl.sh",
    "/usr/local/lib/testssl.sh/testssl.sh",
    "/usr/local/testssl.sh/testssl.sh",
)

DEFAULT_TESTSSL_REPOSITORY = "https://github.com/testssl/testssl.sh.git"
DEFAULT_TESTSSL_BRANCH = "3.3dev"
TESTSSL_CACHE_KEEP_VERSIONS = 3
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
        return [
            finding
            for finding in self.findings
            if is_actionable_security_finding(finding)
        ]

    @property
    def scanner_warnings(self) -> list[Finding]:
        return [
            finding
            for finding in self.findings
            if finding.severity == "WARN"
            and not is_benign_scanner_warning(finding)
        ]

    @property
    def ignored_scanner_warnings(self) -> list[Finding]:
        return [
            finding
            for finding in self.findings
            if finding.severity == "WARN"
            and is_benign_scanner_warning(finding)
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


def run_command(
    command: list[str],
    *,
    timeout: int,
    input_text: str | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        input=input_text,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
        check=False,
        env=env,
    )


def ping_check(host: str, *, count: int = 1, timeout: int = 1) -> bool:
    try:
        result = run_command(
            ["ping", "-c", str(count), "-W", str(timeout), host],
            timeout=max(3, count * timeout + 2),
        )
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False


def resolve_cname(host: str, *, timeout: int = 3, max_depth: int = 10) -> str:
    """Return the CNAME chain while preserving the original host for SNI."""
    aliases: list[str] = []
    current = host.rstrip(".")

    for _ in range(max_depth):
        try:
            result = run_command(["dig", "+short", "CNAME", current], timeout=timeout)
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            return " -> ".join(aliases) if aliases else "-"

        names = result.stdout.strip().splitlines()
        if not names:
            break

        target = names[0].strip().rstrip(".")
        if not target or target == current or target in aliases:
            break

        aliases.append(target)
        current = target

    return " -> ".join(aliases) if aliases else "-"


def resolve_addresses(host: str, port: int) -> list[str]:
    addresses: set[str] = set()
    for family, _, _, _, sockaddr in socket.getaddrinfo(
        host, port, type=socket.SOCK_STREAM
    ):
        if family in {socket.AF_INET, socket.AF_INET6}:
            addresses.add(sockaddr[0])
    return sorted(addresses)


def tcp_check(host: str, port: int, *, timeout: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def detect_http_service(host: str, port: int, *, timeout: int) -> bool:
    """Return True when the TLS service answers with an HTTP/1.x status line.

    The probe forces ALPN http/1.1 and reads only the beginning of the reply.
    This avoids forcing HTTP checks on TURN and other generic TLS services
    which happen to listen on port 443.
    """
    try:
        context = ssl.create_default_context()
        context.set_alpn_protocols(["http/1.1"])
        with socket.create_connection((host, port), timeout=timeout) as raw_socket:
            with context.wrap_socket(raw_socket, server_hostname=host) as tls_socket:
                tls_socket.settimeout(timeout)
                request = (
                    f"HEAD / HTTP/1.1\r\n"
                    f"Host: {host}\r\n"
                    f"User-Agent: {DEFAULT_USER_AGENT}\r\n"
                    "Connection: close\r\n\r\n"
                )
                tls_socket.sendall(request.encode("ascii"))
                response = tls_socket.recv(512)
        return response.startswith(b"HTTP/")
    except (ssl.SSLError, OSError, UnicodeError):
        return False


def fetch_pem_certificates(host: str, port: int, *, timeout: int) -> list[str]:
    command = [
        "openssl",
        "s_client",
        "-connect",
        f"{host}:{port}",
        "-servername",
        host,
        "-showcerts",
    ]
    try:
        result = run_command(command, timeout=timeout, input_text="\n")
    except FileNotFoundError as exc:
        raise RuntimeError("openssl is not installed") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("openssl s_client timed out") from exc

    certificates = re.findall(
        r"-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----",
        result.stdout,
    )
    if not certificates:
        details = result.stderr.strip().splitlines()
        suffix = f": {details[-1]}" if details else ""
        raise RuntimeError(f"no certificate received{suffix}")
    return certificates


def parse_openssl_time(value: str) -> datetime:
    parsed = datetime.strptime(value, "%b %d %H:%M:%S %Y %Z")
    return parsed.replace(tzinfo=timezone.utc)


def format_date(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d") if value else "-"


def parse_certificate(pem: str, *, timeout: int = 5) -> dict[str, Any]:
    command = [
        "openssl",
        "x509",
        "-noout",
        "-issuer",
        "-subject",
        "-dates",
        "-ext",
        "subjectAltName",
    ]
    try:
        result = run_command(command, timeout=timeout, input_text=pem)
    except FileNotFoundError as exc:
        raise RuntimeError("openssl is not installed") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("openssl x509 timed out") from exc

    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "openssl x509 failed")

    issuer = "-"
    common_name = "-"
    not_before_dt: datetime | None = None
    not_after_dt: datetime | None = None
    sans: list[str] = []

    for line in result.stdout.splitlines():
        stripped = line.strip()
        if line.startswith("issuer="):
            issuer = line.split("=", 1)[1].strip()
        elif line.startswith("subject="):
            subject = line.split("=", 1)[1].strip()
            match = re.search(r"(?:^|[,/])\s*CN\s*=\s*([^,/]+)", subject)
            if not match:
                match = re.search(r"CN\s*=\s*([^,/]+)", subject)
            if match:
                common_name = match.group(1).strip()
        elif line.startswith("notBefore="):
            not_before_dt = parse_openssl_time(line.split("=", 1)[1].strip())
        elif line.startswith("notAfter="):
            not_after_dt = parse_openssl_time(line.split("=", 1)[1].strip())
        elif "DNS:" in stripped:
            sans.extend(re.findall(r"DNS:([^,\s]+)", stripped))

    now = datetime.now(timezone.utc)
    days_left = None
    if not_after_dt is not None:
        days_left = int((not_after_dt - now).total_seconds() // 86400)

    return {
        "issuer": issuer,
        "common_name": common_name,
        "sans": sorted(set(sans)),
        "not_before": format_date(not_before_dt),
        "not_after": format_date(not_after_dt),
        "not_before_dt": not_before_dt,
        "not_after_dt": not_after_dt,
        "days_left": days_left,
    }


def openssl_x509(
    pem: str,
    arguments: list[str],
    *,
    timeout: int,
) -> subprocess.CompletedProcess[str]:
    try:
        return run_command(
            ["openssl", "x509", "-noout", *arguments],
            timeout=timeout,
            input_text=pem,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("openssl is not installed") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("openssl x509 timed out") from exc


def unique_http_uris(values: Iterable[str]) -> list[str]:
    uris: list[str] = []
    seen: set[str] = set()
    for value in values:
        uri = value.strip()
        scheme = urllib.parse.urlparse(uri).scheme.lower()
        if scheme not in {"http", "https"} or uri in seen:
            continue
        seen.add(uri)
        uris.append(uri)
    return uris


def extract_ocsp_uris(pem: str, *, timeout: int) -> list[str]:
    result = openssl_x509(pem, ["-ocsp_uri"], timeout=timeout)
    if result.returncode != 0:
        return []
    return unique_http_uris(result.stdout.splitlines())


def extract_crl_uris(pem: str, *, timeout: int) -> list[str]:
    result = openssl_x509(
        pem,
        ["-ext", "crlDistributionPoints"],
        timeout=timeout,
    )
    if result.returncode != 0:
        return []
    return unique_http_uris(re.findall(r"URI:([^\s,]+)", result.stdout))


def extract_ca_issuer_uris(pem: str, *, timeout: int) -> list[str]:
    result = openssl_x509(
        pem,
        ["-ext", "authorityInfoAccess"],
        timeout=timeout,
    )
    if result.returncode != 0:
        return []
    return unique_http_uris(
        re.findall(r"CA Issuers\s*-\s*URI:([^\s,]+)", result.stdout)
    )


def download_url(
    url: str,
    *,
    timeout: int,
    max_bytes: int,
    cache: RevocationCache,
) -> bytes:
    cached = cache.get(url)
    if cached is not None:
        return cached

    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/pkix-cert, application/pkix-crl, */*",
            "User-Agent": DEFAULT_USER_AGENT,
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            final_scheme = urllib.parse.urlparse(response.geturl()).scheme.lower()
            if final_scheme not in {"http", "https"}:
                raise RuntimeError(
                    f"redirected to unsupported URI scheme {final_scheme!r}"
                )

            content_length = response.headers.get("Content-Length")
            if content_length:
                try:
                    if int(content_length) > max_bytes:
                        raise RuntimeError(
                            "download is larger than "
                            f"{max_bytes // (1024 * 1024)} MiB"
                        )
                except ValueError:
                    pass

            payload = response.read(max_bytes + 1)
            if len(payload) > max_bytes:
                raise RuntimeError(
                    f"download exceeded {max_bytes // (1024 * 1024)} MiB"
                )
            cache.put(url, payload)
            return payload
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"HTTP {exc.code}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"connection failed: {exc.reason}") from exc
    except TimeoutError as exc:
        raise RuntimeError("download timed out") from exc


def write_x509_certificate(
    payload: bytes,
    output_path: Path,
    *,
    timeout: int,
) -> bool:
    raw_path = output_path.with_suffix(".download")
    raw_path.write_bytes(payload)
    inform_options = (
        []
        if payload.lstrip().startswith(b"-----BEGIN CERTIFICATE-----")
        else ["-inform", "DER"]
    )
    try:
        result = run_command(
            [
                "openssl",
                "x509",
                *inform_options,
                "-in",
                str(raw_path),
                "-out",
                str(output_path),
            ],
            timeout=timeout,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False
    return result.returncode == 0


def certificate_is_issued_by(
    certificate_path: Path,
    issuer_path: Path,
    *,
    timeout: int,
) -> bool:
    try:
        result = run_command(
            [
                "openssl",
                "verify",
                "-no_check_time",
                "-partial_chain",
                "-trusted",
                str(issuer_path),
                str(certificate_path),
            ],
            timeout=timeout,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False
    return result.returncode == 0


def find_issuer_certificate(
    pem_chain: list[str],
    leaf_path: Path,
    temp_path: Path,
    *,
    timeout: int,
    max_download_bytes: int,
    cache: RevocationCache,
) -> tuple[Path | None, list[str]]:
    details: list[str] = []

    for index, pem in enumerate(pem_chain[1:], start=1):
        candidate = temp_path / f"chain-{index}.pem"
        candidate.write_text(pem, encoding="ascii")
        if certificate_is_issued_by(leaf_path, candidate, timeout=timeout):
            return candidate, details

    for index, uri in enumerate(
        extract_ca_issuer_uris(pem_chain[0], timeout=timeout),
        start=1,
    ):
        candidate = temp_path / f"downloaded-issuer-{index}.pem"
        try:
            payload = download_url(
                uri,
                timeout=timeout,
                max_bytes=max_download_bytes,
                cache=cache,
            )
            if not write_x509_certificate(payload, candidate, timeout=timeout):
                details.append(
                    f"issuer {uri}: downloaded data is not an X.509 certificate"
                )
                continue
            if certificate_is_issued_by(leaf_path, candidate, timeout=timeout):
                return candidate, details
            details.append(
                f"issuer {uri}: certificate does not issue the server certificate"
            )
        except RuntimeError as exc:
            details.append(f"issuer {uri}: {exc}")

    return None, details


def concise_command_error(result: subprocess.CompletedProcess[str]) -> str:
    lines = [
        line.strip()
        for line in (result.stderr + "\n" + result.stdout).splitlines()
        if line.strip()
    ]
    return lines[-1] if lines else f"OpenSSL exited with status {result.returncode}"


def check_ocsp(
    leaf_path: Path,
    issuer_path: Path,
    uri: str,
    *,
    timeout: int,
) -> RevocationResult:
    source = f"OCSP {uri}"
    command = [
        "openssl",
        "ocsp",
        "-issuer",
        str(issuer_path),
        "-cert",
        str(leaf_path),
        "-url",
        uri,
        "-CAfile",
        str(issuer_path),
        "-partial_chain",
        "-no_nonce",
        "-validity_period",
        "300",
        "-status_age",
        "86400",
        "-timeout",
        str(timeout),
    ]
    try:
        result = run_command(command, timeout=timeout + 5)
    except FileNotFoundError:
        return RevocationResult(
            status=REVOCATION_UNAVAILABLE,
            sources=[source],
            details=["openssl is not installed"],
        )
    except subprocess.TimeoutExpired:
        return RevocationResult(
            status=REVOCATION_UNAVAILABLE,
            sources=[source],
            details=["OCSP query timed out"],
        )
    except OSError as exc:
        return RevocationResult(
            status=REVOCATION_UNAVAILABLE,
            sources=[source],
            details=[f"OCSP query failed: {exc}"],
        )

    output = result.stdout + "\n" + result.stderr
    verified = "response verify ok" in output.lower()
    status_match = re.search(
        r"(?mi)^[^:\r\n]+:\s*(good|revoked|unknown)\s*$",
        output,
    )
    if not verified:
        return RevocationResult(
            status=REVOCATION_UNAVAILABLE,
            sources=[source],
            details=[
                "OCSP response could not be verified: "
                f"{concise_command_error(result)}"
            ],
        )
    if not status_match:
        return RevocationResult(
            status=REVOCATION_UNAVAILABLE,
            sources=[source],
            details=[
                "OCSP response contained no certificate status: "
                f"{concise_command_error(result)}"
            ],
        )

    status_text = status_match.group(1).lower()
    if status_text == "good":
        return RevocationResult(status=REVOCATION_GOOD, sources=[source])
    if status_text == "unknown":
        return RevocationResult(
            status=REVOCATION_UNKNOWN,
            sources=[source],
            details=["the OCSP responder returned 'unknown'"],
        )

    time_match = re.search(r"(?mi)^\s*Revocation Time:\s*(.+?)\s*$", output)
    reason_match = re.search(r"(?mi)^\s*Reason:\s*(.+?)\s*$", output)
    return RevocationResult(
        status=REVOCATION_REVOKED,
        sources=[source],
        details=["the issuing CA reports the certificate as revoked"],
        revocation_time=time_match.group(1).strip() if time_match else None,
        revocation_reason=reason_match.group(1).strip() if reason_match else None,
    )


def write_crl(payload: bytes, output_path: Path, *, timeout: int) -> bool:
    raw_path = output_path.with_suffix(".download")
    raw_path.write_bytes(payload)
    inform_options = (
        []
        if payload.lstrip().startswith(b"-----BEGIN X509 CRL-----")
        else ["-inform", "DER"]
    )
    try:
        result = run_command(
            [
                "openssl",
                "crl",
                *inform_options,
                "-in",
                str(raw_path),
                "-out",
                str(output_path),
            ],
            timeout=timeout,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False
    return result.returncode == 0


def check_crl(
    leaf_path: Path,
    issuer_path: Path,
    uri: str,
    crl_path: Path,
    *,
    timeout: int,
    max_download_bytes: int,
    cache: RevocationCache,
) -> RevocationResult:
    source = f"CRL {uri}"
    try:
        payload = download_url(
            uri,
            timeout=timeout,
            max_bytes=max_download_bytes,
            cache=cache,
        )
    except RuntimeError as exc:
        return RevocationResult(
            status=REVOCATION_UNAVAILABLE,
            sources=[source],
            details=[f"CRL download failed: {exc}"],
        )

    if not write_crl(payload, crl_path, timeout=timeout):
        return RevocationResult(
            status=REVOCATION_UNAVAILABLE,
            sources=[source],
            details=["downloaded data is not a supported DER/PEM CRL"],
        )

    command = [
        "openssl",
        "verify",
        "-crl_check",
        "-partial_chain",
        "-trusted",
        str(issuer_path),
        "-CRLfile",
        str(crl_path),
        str(leaf_path),
    ]
    try:
        result = run_command(command, timeout=timeout)
    except FileNotFoundError:
        return RevocationResult(
            status=REVOCATION_UNAVAILABLE,
            sources=[source],
            details=["openssl is not installed"],
        )
    except subprocess.TimeoutExpired:
        return RevocationResult(
            status=REVOCATION_UNAVAILABLE,
            sources=[source],
            details=["CRL verification timed out"],
        )
    except OSError as exc:
        return RevocationResult(
            status=REVOCATION_UNAVAILABLE,
            sources=[source],
            details=[f"CRL verification failed: {exc}"],
        )

    output = result.stdout + "\n" + result.stderr
    if "certificate revoked" in output.lower():
        return RevocationResult(
            status=REVOCATION_REVOKED,
            sources=[source],
            details=[
                "the certificate serial number is present in the CA's signed CRL"
            ],
        )
    if result.returncode == 0:
        return RevocationResult(status=REVOCATION_GOOD, sources=[source])
    return RevocationResult(
        status=REVOCATION_UNAVAILABLE,
        sources=[source],
        details=[
            f"CRL could not be validated: {concise_command_error(result)}"
        ],
    )


def combine_revocation_results(
    observations: list[RevocationResult],
) -> RevocationResult:
    precedence = (
        REVOCATION_REVOKED,
        REVOCATION_GOOD,
        REVOCATION_UNKNOWN,
        REVOCATION_UNAVAILABLE,
    )
    status = next(
        (
            candidate
            for candidate in precedence
            if any(item.status == candidate for item in observations)
        ),
        REVOCATION_UNAVAILABLE,
    )
    selected = [item for item in observations if item.status == status]
    all_details = [
        detail
        for item in observations
        for detail in item.details
    ]
    return RevocationResult(
        status=status,
        sources=list(
            dict.fromkeys(
                source
                for item in selected
                for source in item.sources
            )
        ),
        details=list(dict.fromkeys(all_details)),
        revocation_time=next(
            (item.revocation_time for item in selected if item.revocation_time),
            None,
        ),
        revocation_reason=next(
            (item.revocation_reason for item in selected if item.revocation_reason),
            None,
        ),
    )


def check_revocation(
    pem_chain: list[str],
    *,
    timeout: int,
    max_download_bytes: int,
    cache: RevocationCache,
) -> RevocationResult:
    leaf = pem_chain[0]
    crl_uris = extract_crl_uris(leaf, timeout=timeout)
    ocsp_uris = extract_ocsp_uris(leaf, timeout=timeout)
    if not crl_uris and not ocsp_uris:
        return RevocationResult(
            status=REVOCATION_NOT_PROVIDED,
            details=[
                "the certificate contains neither a supported HTTP(S) CRL "
                "nor an OCSP URI"
            ],
        )

    with tempfile.TemporaryDirectory(prefix="check-tls-revocation-") as directory:
        temp_path = Path(directory)
        leaf_path = temp_path / "leaf.pem"
        leaf_path.write_text(leaf, encoding="ascii")
        issuer_path, issuer_details = find_issuer_certificate(
            pem_chain,
            leaf_path,
            temp_path,
            timeout=timeout,
            max_download_bytes=max_download_bytes,
            cache=cache,
        )
        if issuer_path is None:
            return RevocationResult(
                status=REVOCATION_UNAVAILABLE,
                details=[
                    "the leaf certificate's issuer certificate could not be obtained",
                    *issuer_details,
                ],
            )

        observations: list[RevocationResult] = []
        for index, uri in enumerate(crl_uris, start=1):
            observation = check_crl(
                leaf_path,
                issuer_path,
                uri,
                temp_path / f"crl-{index}.pem",
                timeout=timeout,
                max_download_bytes=max_download_bytes,
                cache=cache,
            )
            observations.append(observation)
            if observation.status in {REVOCATION_GOOD, REVOCATION_REVOKED}:
                break

        if any(item.status == REVOCATION_REVOKED for item in observations):
            combined = combine_revocation_results(observations)
            combined.details = list(
                dict.fromkeys([*issuer_details, *combined.details])
            )
            return combined

        for uri in ocsp_uris:
            observation = check_ocsp(
                leaf_path,
                issuer_path,
                uri,
                timeout=timeout,
            )
            observations.append(observation)
            if observation.status in {
                REVOCATION_GOOD,
                REVOCATION_REVOKED,
                REVOCATION_UNKNOWN,
            }:
                break

        if not observations:
            return RevocationResult(
                status=REVOCATION_UNAVAILABLE,
                details=["no supported revocation endpoint could be checked"],
            )
        combined = combine_revocation_results(observations)
        combined.details = list(
            dict.fromkeys([*issuer_details, *combined.details])
        )
        return combined


def check_local(
    host: str,
    port: int,
    *,
    timeout: int,
    do_ping: bool,
    revocation_mode: str,
    revocation_timeout: int,
    revocation_max_download_bytes: int,
    revocation_cache: RevocationCache,
) -> LocalResult:
    result = LocalResult(host=host, port=port)
    if revocation_mode != "off":
        result.revocation = RevocationResult(
            status=REVOCATION_UNAVAILABLE,
            details=["the server certificate was not available for a revocation check"],
        )
    result.cname = resolve_cname(host)
    result.ping = ping_check(host) if do_ping else False

    try:
        result.addresses = resolve_addresses(host, port)
        result.dns = bool(result.addresses)
    except socket.gaierror as exc:
        result.errors.append(f"DNS resolution failed: {exc}")
        return result

    result.tcp = tcp_check(host, port, timeout=timeout)
    if not result.tcp:
        result.errors.append(f"TCP connection to port {port} failed")
        return result

    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as raw_socket:
            with context.wrap_socket(raw_socket, server_hostname=host) as tls_socket:
                result.verified = True
                result.tls_version = tls_socket.version() or "-"
                cipher = tls_socket.cipher()
                result.cipher = cipher[0] if cipher else "-"
    except ssl.SSLCertVerificationError as exc:
        result.errors.append(f"certificate verification failed: {exc.verify_message}")
    except (ssl.SSLError, OSError) as exc:
        result.errors.append(f"TLS handshake failed: {exc}")

    try:
        pem_chain = fetch_pem_certificates(
            host,
            port,
            timeout=max(10, timeout * 2),
        )
        certificate = parse_certificate(pem_chain[0])
        result.issuer = certificate["issuer"]
        result.common_name = certificate["common_name"]
        result.sans = certificate["sans"]
        result.not_before = certificate["not_before"]
        result.not_after = certificate["not_after"]
        result.days_left = certificate["days_left"]

        now = datetime.now(timezone.utc)
        not_before_dt = certificate["not_before_dt"]
        not_after_dt = certificate["not_after_dt"]
        result.date_valid = bool(
            not_before_dt
            and not_after_dt
            and not_before_dt <= now <= not_after_dt
        )
        if not result.date_valid:
            result.errors.append("certificate is not currently valid")

        if revocation_mode != "off":
            result.revocation = check_revocation(
                pem_chain,
                timeout=revocation_timeout,
                max_download_bytes=revocation_max_download_bytes,
                cache=revocation_cache,
            )
    except RuntimeError as exc:
        result.errors.append(str(exc))

    if result.verified:
        result.http_detected = detect_http_service(
            host,
            port,
            timeout=max(2, timeout),
        )

    return result


def find_testssl(explicit_path: str | None) -> str:
    candidates: list[str] = []
    if explicit_path:
        candidates.append(explicit_path)
    else:
        path_candidate = shutil.which("testssl.sh")
        if path_candidate:
            candidates.append(path_candidate)
        candidates.extend(DEFAULT_TESTSSL_PATHS)

    for candidate in candidates:
        path = Path(candidate).expanduser()
        if path.is_dir():
            path = path / "testssl.sh"
        if path.is_file() and os.access(path, os.X_OK):
            return str(path.resolve())

    if explicit_path:
        raise ScanError(f"testssl.sh was not found or executable: {explicit_path}")
    raise ScanError("testssl.sh was not found")


def default_testssl_cache_dir() -> Path:
    xdg_cache = os.environ.get("XDG_CACHE_HOME")
    base = Path(xdg_cache).expanduser() if xdg_cache else Path.home() / ".cache"
    return base / "check-tls" / "testssl.sh"


@contextmanager
def testssl_cache_lock(cache_dir: Path) -> Iterable[None]:
    """Serialize updates so concurrent cron jobs cannot corrupt the cache."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    lock_path = cache_dir / ".update.lock"
    with lock_path.open("a+", encoding="utf-8") as lock_file:
        if fcntl is not None:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            if fcntl is not None:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def read_testssl_version(testssl_path: str) -> str:
    try:
        result = run_command([testssl_path, "--version"], timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return "-"

    lines = [
        normalise_text(line)
        for line in (result.stdout + "\n" + result.stderr).splitlines()
        if normalise_text(line)
    ]
    return lines[0] if lines else "-"


def git_output(command: list[str], *, timeout: int = 60) -> str:
    try:
        result = run_command(command, timeout=timeout)
    except FileNotFoundError as exc:
        raise ScanError("git is required for automatic testssl.sh updates") from exc
    except subprocess.TimeoutExpired as exc:
        raise ScanError("git operation timed out") from exc

    if result.returncode != 0:
        detail = " | ".join(
            (result.stderr.strip() or result.stdout.strip()).splitlines()[-5:]
        )
        raise ScanError(detail or f"git exited with code {result.returncode}")
    return result.stdout.strip()


def remote_branch_commit(repository: str, branch: str) -> str:
    output = git_output(
        ["git", "ls-remote", "--exit-code", repository, f"refs/heads/{branch}"],
        timeout=45,
    )
    first_line = output.splitlines()[0] if output else ""
    commit = first_line.split()[0] if first_line else ""
    if not re.fullmatch(r"[0-9a-fA-F]{40,64}", commit):
        raise ScanError(f"cannot determine remote commit for branch {branch!r}")
    return commit.lower()


def cached_testssl_engine(cache_dir: Path, branch: str, repository: str) -> TestsslEngine | None:
    current = cache_dir / "current"
    script = current / "testssl.sh"
    if not script.is_file() or not os.access(script, os.X_OK):
        return None

    try:
        resolved_dir = current.resolve(strict=True)
        commit = resolved_dir.name
    except OSError:
        commit = "-"

    return TestsslEngine(
        path=str(script.resolve()),
        source="managed-cache",
        version=read_testssl_version(str(script.resolve())),
        commit=commit,
        branch=branch,
        repository=repository,
    )


def validate_testssl_checkout(checkout_dir: Path) -> tuple[str, str]:
    script = checkout_dir / "testssl.sh"
    if not script.is_file():
        raise ScanError("downloaded testssl.sh checkout contains no testssl.sh")
    script.chmod(script.stat().st_mode | 0o111)

    commit = git_output(
        ["git", "-C", str(checkout_dir), "rev-parse", "HEAD"],
        timeout=15,
    ).splitlines()[0]
    if not re.fullmatch(r"[0-9a-fA-F]{40,64}", commit):
        raise ScanError("downloaded testssl.sh checkout has no valid Git commit")

    try:
        probe = run_command([str(script), "--version"], timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ScanError(f"downloaded testssl.sh failed validation: {exc}") from exc
    if probe.returncode != 0:
        detail = " | ".join((probe.stderr or probe.stdout).strip().splitlines()[-5:])
        raise ScanError(
            "downloaded testssl.sh failed validation"
            + (f": {detail}" if detail else "")
        )

    version = read_testssl_version(str(script))
    return commit.lower(), version


def activate_testssl_version(cache_dir: Path, version_dir: Path) -> None:
    current = cache_dir / "current"
    temporary_link = cache_dir / f".current-{os.getpid()}-{time.time_ns()}"
    relative_target = os.path.relpath(version_dir, cache_dir)
    os.symlink(relative_target, temporary_link)
    os.replace(temporary_link, current)


def cleanup_testssl_versions(cache_dir: Path, active_commit: str) -> None:
    versions_dir = cache_dir / "versions"
    if not versions_dir.is_dir():
        return

    candidates = [
        path
        for path in versions_dir.iterdir()
        if path.is_dir() and not path.name.startswith(".")
    ]
    candidates.sort(key=lambda path: path.stat().st_mtime, reverse=True)

    keep = {active_commit}
    keep.update(path.name for path in candidates[:TESTSSL_CACHE_KEEP_VERSIONS])
    for path in candidates:
        if path.name not in keep:
            shutil.rmtree(path, ignore_errors=True)


def testssl_update_due(cache_dir: Path, policy: str, cached: TestsslEngine | None) -> bool:
    if policy == "always":
        return True
    if policy == "never":
        return False
    if cached is None:
        return True

    last_check = cache_dir / ".last-update-check"
    try:
        age = time.time() - last_check.stat().st_mtime
    except OSError:
        return True
    return age >= 24 * 60 * 60


def provision_testssl(
    *,
    explicit_path: str | None,
    cache_dir: Path,
    repository: str,
    branch: str,
    update_policy: str,
    require_update: bool,
) -> TestsslEngine:
    """Return an explicit scanner or atomically maintain an official checkout."""
    if explicit_path:
        path = find_testssl(explicit_path)
        return TestsslEngine(
            path=path,
            source="explicit",
            version=read_testssl_version(path),
        )

    with testssl_cache_lock(cache_dir):
        cached = cached_testssl_engine(cache_dir, branch, repository)
        if not testssl_update_due(cache_dir, update_policy, cached):
            if cached is None:
                raise ScanError(
                    "no cached testssl.sh version is available and updates are disabled"
                )
            return cached

        try:
            remote_commit = remote_branch_commit(repository, branch)
            (cache_dir / ".last-update-check").touch()

            if cached is not None and cached.commit == remote_commit:
                return cached

            versions_dir = cache_dir / "versions"
            versions_dir.mkdir(parents=True, exist_ok=True)
            destination = versions_dir / remote_commit

            if destination.is_dir():
                commit, version = validate_testssl_checkout(destination)
            else:
                temporary = versions_dir / (
                    f".clone-{remote_commit[:12]}-{os.getpid()}-{time.time_ns()}"
                )
                try:
                    git_output(
                        [
                            "git",
                            "clone",
                            "--quiet",
                            "--depth",
                            "1",
                            "--single-branch",
                            "--branch",
                            branch,
                            repository,
                            str(temporary),
                        ],
                        timeout=180,
                    )
                    commit, version = validate_testssl_checkout(temporary)
                    destination = versions_dir / commit
                    if destination.exists():
                        shutil.rmtree(temporary, ignore_errors=True)
                    else:
                        os.replace(temporary, destination)
                finally:
                    if temporary.exists():
                        shutil.rmtree(temporary, ignore_errors=True)

            activate_testssl_version(cache_dir, destination)
            cleanup_testssl_versions(cache_dir, commit)
            return TestsslEngine(
                path=str((destination / "testssl.sh").resolve()),
                source="managed-download",
                version=version,
                commit=commit,
                branch=branch,
                repository=repository,
                updated=cached is None or cached.commit != commit,
            )
        except ScanError as exc:
            if cached is None or require_update:
                raise
            cached.update_warning = (
                f"testssl.sh update failed; using cached commit {cached.commit}: {exc}"
            )
            return cached


def normalise_severity(value: Any) -> str:
    severity = str(value or "INFO").strip().upper()
    return severity if severity in KNOWN_SEVERITIES else "INFO"


def is_benign_scanner_warning(finding: Finding) -> bool:
    """Ignore diagnostics which do not reduce normal HTTPS scan coverage."""
    identifier = finding.identifier.lower()
    text = finding.text.lower()
    return (
        identifier == "engine_problem"
        and "gost" in text
        and "engine" in text
    )


def is_placeholder_finding(finding: Finding) -> bool:
    """Filter section placeholders emitted by pretty JSON."""
    return (
        finding.identifier.lower() == "security_headers"
        and finding.text.strip() in {"", "-", "--"}
    )


def is_actionable_security_finding(finding: Finding) -> bool:
    return (
        finding.severity in SECURITY_SEVERITY_ORDER
        and finding.severity not in {"OK", "INFO"}
        and not is_placeholder_finding(finding)
        and finding.identifier != "overall_grade"
        and not finding.identifier.startswith("grade_cap_reason_")
        and not finding.identifier.startswith("grade_cap_warning_")
    )


def normalise_text(value: Any) -> str:
    if isinstance(value, str):
        return re.sub(r"\s+", " ", value).strip()
    if value is None:
        return ""
    return re.sub(r"\s+", " ", str(value)).strip()


def collect_findings(
    node: Any,
    section: str = "",
    identifier_hint: str = "",
) -> list[Finding]:
    """Recursively extract findings from flat and pretty testssl.sh JSON."""
    findings: list[Finding] = []

    if isinstance(node, dict):
        identifier = node.get("id") or node.get("identifier") or identifier_hint
        finding_text = node.get("finding")
        severity = node.get("severity")

        if identifier is not None and finding_text is not None and severity is not None:
            findings.append(
                Finding(
                    identifier=normalise_text(identifier),
                    severity=normalise_severity(severity),
                    text=normalise_text(finding_text),
                    section=section,
                    cve=normalise_text(node.get("cve")),
                    cwe=normalise_text(node.get("cwe")),
                )
            )

        for key, value in node.items():
            if key in {"id", "identifier", "severity", "finding", "cve", "cwe"}:
                continue
            next_section = section
            if isinstance(value, (dict, list)) and key not in {
                "scanResult",
                "scan_results",
                "results",
                "findings",
            }:
                next_section = key
            findings.extend(collect_findings(value, next_section, str(key)))

    elif isinstance(node, list):
        for item in node:
            findings.extend(collect_findings(item, section, identifier_hint))

    return findings


def deduplicate_findings(findings: Iterable[Finding]) -> list[Finding]:
    result: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()
    for finding in findings:
        key = (finding.identifier, finding.severity, finding.text)
        if key not in seen:
            seen.add(key)
            result.append(finding)
    return result


def extract_testssl_result(report: Any, *, mode: str, return_code: int) -> TestsslResult:
    findings = deduplicate_findings(collect_findings(report))

    grades = [
        finding.text
        for finding in findings
        if finding.identifier == "overall_grade" and finding.text in GRADE_ORDER
    ]
    worst_grade = (
        min(grades, key=lambda grade: GRADE_ORDER.get(grade, -1)) if grades else "-"
    )

    grade_reasons = [
        finding.text
        for finding in findings
        if finding.identifier.startswith("grade_cap_reason_")
    ]
    grade_warnings = [
        finding.text
        for finding in findings
        if finding.identifier.startswith("grade_cap_warning_")
    ]

    return TestsslResult(
        mode=mode,
        grades=grades,
        worst_grade=worst_grade,
        findings=findings,
        grade_reasons=list(dict.fromkeys(grade_reasons)),
        grade_warnings=list(dict.fromkeys(grade_warnings)),
        return_code=return_code,
        raw_report=report,
    )


def testssl_supports_rating_only(testssl_path: str) -> bool:
    """Return whether this testssl.sh version supports --rating-only."""
    try:
        result = run_command([testssl_path, "--help"], timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return "--rating-only" in (result.stdout + result.stderr)


def run_testssl(
    host: str,
    port: int,
    *,
    testssl_path: str,
    mode: str,
    timeout: int,
    assume_http: bool,
    one_address: bool,
    keep_json_dir: Path | None,
    rating_only_supported: bool,
) -> TestsslResult:
    with tempfile.TemporaryDirectory(prefix="check-tls-") as temp_dir:
        report_path = Path(temp_dir) / "testssl.json"
        command = [
            testssl_path,
            "--quiet",
            "--color",
            "0",
            "--warnings",
            "batch",
            "--mapping",
            "iana",
            "--jsonfile-pretty",
            str(report_path),
            "--overwrite",
        ]

        effective_mode = mode
        if mode == "rating" and rating_only_supported:
            command.append("--rating-only")
        elif mode == "rating":
            # Stable testssl.sh 3.2 releases may not provide --rating-only.
            # A full scan still produces the same rating, only more slowly.
            effective_mode = "full-fallback"
        if assume_http:
            command.append("--assume-http")
        if one_address:
            command.extend(["--ip", "one"])

        command.append(f"{host}:{port}")

        env = os.environ.copy()
        # Keep the scan local. In particular, do not retrieve CRLs, OCSP data,
        # or the HSTS preload list from external services.
        env["PHONE_OUT"] = "false"
        env["COLOR"] = "0"
        env["WARNINGS"] = "batch"

        try:
            process = run_command(command, timeout=timeout, env=env)
        except subprocess.TimeoutExpired as exc:
            return TestsslResult(
                mode=effective_mode,
                scan_error=f"testssl.sh timed out after {timeout} seconds",
            )
        except OSError as exc:
            return TestsslResult(mode=effective_mode, scan_error=f"cannot run testssl.sh: {exc}")

        if not report_path.exists():
            stderr_tail = " | ".join(process.stderr.strip().splitlines()[-5:])
            stdout_tail = " | ".join(process.stdout.strip().splitlines()[-5:])
            detail = stderr_tail or stdout_tail or "no diagnostic output"
            return TestsslResult(
                mode=effective_mode,
                return_code=process.returncode,
                scan_error=(
                    f"testssl.sh did not create a JSON report "
                    f"(exit {process.returncode}): {detail}"
                ),
            )

        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return TestsslResult(
                mode=effective_mode,
                return_code=process.returncode,
                scan_error=f"cannot parse testssl.sh JSON report: {exc}",
            )

        if keep_json_dir is not None:
            keep_json_dir.mkdir(parents=True, exist_ok=True)
            destination = keep_json_dir / f"{host.replace(':', '_')}-{port}.json"
            shutil.copy2(report_path, destination)

        result = extract_testssl_result(
            report,
            mode=effective_mode,
            return_code=process.returncode,
        )

        # testssl.sh uses non-zero exit codes for scanner/runtime problems.
        # A security finding itself normally does not produce a non-zero exit.
        if process.returncode != 0:
            stderr_tail = " | ".join(process.stderr.strip().splitlines()[-5:])
            result.scan_error = (
                f"testssl.sh exited with code {process.returncode}"
                + (f": {stderr_tail}" if stderr_tail else "")
            )

        if result.worst_grade == "-" and result.scan_error is None:
            result.scan_error = "testssl.sh report contains no overall grade"

        return result


def grade_meets_minimum(grade: str, minimum: str) -> bool:
    return GRADE_ORDER.get(grade, -1) >= GRADE_ORDER[minimum]


def severity_at_least(severity: str, threshold: str) -> bool:
    if severity not in SECURITY_SEVERITY_ORDER:
        return False
    return (
        SECURITY_SEVERITY_ORDER[severity]
        >= SECURITY_SEVERITY_ORDER[threshold]
    )


def evaluate_host(local: LocalResult, scan: TestsslResult | None, args: argparse.Namespace) -> HostResult:
    result = HostResult(local=local, testssl=scan)

    if not local.dns:
        result.failures.append("DNS resolution failed")
    if not local.tcp:
        result.failures.append(f"TCP port {local.port} is not reachable")
    if not local.verified:
        result.failures.append("certificate chain or hostname verification failed")
    if not local.date_valid:
        result.failures.append("certificate validity period check failed")
    if local.days_left is not None and local.days_left < args.warn_days:
        result.failures.append(
            f"certificate expires in {local.days_left} days; threshold is {args.warn_days} days"
        )
    if local.revocation.status == REVOCATION_REVOKED:
        result.failures.append("certificate has been revoked by its issuing CA")
    elif args.revocation == "hard" and local.revocation.status != REVOCATION_GOOD:
        result.failures.append(
            "a good certificate revocation status could not be established "
            f"(status: {local.revocation.status})"
        )
    elif args.revocation == "soft" and local.revocation.status not in {
        REVOCATION_GOOD,
        REVOCATION_OFF,
    }:
        result.warnings.append(
            "certificate revocation status is not conclusive "
            f"(status: {local.revocation.status})"
        )

    for error in local.errors:
        if error not in result.failures:
            result.failures.append(error)

    if scan is not None:
        if scan.scan_error:
            result.failures.append(scan.scan_error)
        elif not grade_meets_minimum(scan.worst_grade, args.min_grade):
            result.failures.append(
                f"TLS grade {scan.worst_grade} is below required grade {args.min_grade}"
            )

        significant = [
            finding
            for finding in scan.security_findings
            if severity_at_least(finding.severity, args.fail_severity)
        ]
        if significant:
            worst = max(
                significant,
                key=lambda finding: SECURITY_SEVERITY_ORDER.get(
                    finding.severity, -1
                ),
            )
            result.failures.append(
                f"testssl.sh reports {worst.severity} findings"
            )

        if args.fail_on_scan_warning and scan.scanner_warnings:
            result.failures.append(
                "testssl.sh reports incomplete or unreliable checks"
            )

    return result


def load_hostnames(positional: list[str], filename: str | None) -> list[str]:
    hosts = list(positional)
    if filename:
        for line in Path(filename).read_text(encoding="utf-8").splitlines():
            value = line.split("#", 1)[0].strip()
            if value:
                hosts.append(value)

    normalised: list[str] = []
    seen: set[str] = set()
    for value in hosts:
        host = value.strip().rstrip(".").lower()
        if host and host not in seen:
            seen.add(host)
            normalised.append(host)
    return normalised


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Check certificates and web-server TLS configuration locally, "
            "with SSL-Labs-like grading from testssl.sh."
        ),
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {SCRIPT_VERSION}",
    )
    parser.add_argument(
        "--prepare-testssl",
        action="store_true",
        help="Download/update testssl.sh, print the active version, and exit",
    )
    parser.add_argument("hostnames", nargs="*", help="Hostnames to check")
    parser.add_argument("-f", "--file", help="Read additional hostnames from a text file")
    parser.add_argument("-p", "--port", type=int, default=443, help="TLS port")
    parser.add_argument("--timeout", type=int, default=5, help="Local socket timeout in seconds")
    parser.add_argument("--warn-days", type=int, default=30, help="Fail below this certificate lifetime")
    parser.add_argument("--no-ping", action="store_true", help="Skip ICMP ping")
    parser.add_argument(
        "--revocation",
        choices=("off", "soft", "hard"),
        default="soft",
        help=(
            "CA revocation policy: off disables checks; soft fails only on a "
            "confirmed revocation; hard also fails if GOOD cannot be established"
        ),
    )
    parser.add_argument(
        "--revocation-timeout",
        type=int,
        default=10,
        help="Timeout per OCSP, CRL, or issuer retrieval in seconds",
    )
    parser.add_argument(
        "--revocation-max-download-mib",
        type=int,
        default=32,
        help="Maximum size of one downloaded issuer certificate or CRL",
    )

    parser.add_argument(
        "--tls-scan",
        choices=("off", "rating", "full"),
        default="rating",
        help="Local TLS scan depth",
    )
    parser.add_argument(
        "--testssl",
        help=(
            "Use this testssl.sh executable and disable managed downloads; "
            "by default an official checkout is maintained in the user cache"
        ),
    )
    parser.add_argument(
        "--testssl-update",
        choices=("always", "daily", "never"),
        default="always",
        help="How often to check the official repository for a newer testssl.sh",
    )
    parser.add_argument(
        "--testssl-branch",
        default=DEFAULT_TESTSSL_BRANCH,
        help="Official Git branch used by the managed testssl.sh checkout",
    )
    parser.add_argument(
        "--testssl-repository",
        default=DEFAULT_TESTSSL_REPOSITORY,
        help="Git repository used for the managed testssl.sh checkout",
    )
    parser.add_argument(
        "--testssl-cache-dir",
        default=str(default_testssl_cache_dir()),
        help="Versioned cache directory for managed testssl.sh checkouts",
    )
    parser.add_argument(
        "--require-testssl-update",
        action="store_true",
        help=(
            "Fail instead of using the cached scanner when the remote update "
            "check or download fails"
        ),
    )
    parser.add_argument(
        "--scan-timeout",
        type=int,
        default=600,
        help="Maximum testssl.sh runtime per host in seconds",
    )
    parser.add_argument(
        "--min-grade",
        choices=tuple(GRADE_ORDER),
        default="A",
        help="Minimum accepted SSL-Labs-like grade",
    )
    parser.add_argument(
        "--fail-severity",
        choices=("MEDIUM", "HIGH", "CRITICAL"),
        default="HIGH",
        help="Fail independently of the grade at this finding severity",
    )
    parser.add_argument(
        "--one-address",
        action="store_true",
        help="Scan one resolved address only; default is to scan all addresses",
    )
    parser.add_argument(
        "--http-mode",
        choices=("auto", "yes", "no"),
        default="auto",
        help=(
            "HTTP handling: detect it per host, force HTTP header checks, "
            "or treat every target as a generic TLS service"
        ),
    )
    parser.add_argument(
        "--no-http",
        action="store_true",
        help="Deprecated alias for --http-mode no",
    )
    parser.add_argument(
        "--fail-on-scan-warning",
        action="store_true",
        help=(
            "Treat non-benign testssl.sh WARN diagnostics as failures even "
            "when testssl.sh exits successfully"
        ),
    )
    parser.add_argument(
        "--details",
        choices=("errors", "all", "none"),
        default="errors",
        help="Detailed console output",
    )
    parser.add_argument(
        "--detail-severity",
        choices=("LOW", "MEDIUM", "HIGH", "CRITICAL"),
        default="MEDIUM",
        help="Lowest severity shown in detailed output",
    )
    parser.add_argument(
        "--max-details",
        type=int,
        default=40,
        help="Maximum number of findings printed per host",
    )
    parser.add_argument(
        "--keep-testssl-json",
        metavar="DIR",
        help="Keep the original testssl.sh JSON report for each host",
    )
    parser.add_argument(
        "--json",
        metavar="FILE",
        help="Write a combined machine-readable report",
    )
    parser.add_argument(
        "--progress",
        action="store_true",
        help="Print per-host progress to stderr",
    )
    parser.add_argument("--pqc", choices=("off", "report", "require"), default="require", help="PQC capability policy; require fails if no acceptable KEX is demonstrated")
    parser.add_argument("--pqc-policy", choices=("nist", "hybrid"), default="nist", help="Require ML-KEM (nist) or also accept SNTRUP (hybrid)")
    parser.add_argument("--ssh", action="store_true", help="Also scan SSH on the positional/file hosts")
    parser.add_argument("--ssh-only", action="store_true", help="Only scan SSH, skip original TLS checks")
    parser.add_argument("--ssh-host", action="append", default=[], help="Additional SSH hostname; repeatable")
    parser.add_argument("--ssh-port", type=int, default=22)
    parser.add_argument("--pqc-only", action="store_true", help="Skip original TLS checks; run just PQC TLS and requested SSH probes")
    parser.add_argument("--pqc-timeout", type=int, default=8, help="Timeout per PQC handshake")
    parser.add_argument("--pqc-openssl", default="openssl", help="OpenSSL executable for PQC probes")
    parser.add_argument("--pqc-ssh", default="ssh", help="OpenSSH executable for PQC probes")
    parser.add_argument("--pqc-ca-file", help="Additional CA file for PQC TLS verification")
    parser.add_argument("--pqc-known-hosts", help="Existing trusted SSH known_hosts file; otherwise isolated unverified TOFU")
    parser.add_argument("--pqc-ssh-user", default="pqc-probe", help="SSH username for unauthenticated probe; no credentials sent")
    parser.add_argument("--color", choices=("auto", "always", "never"), default="auto",
                        help="ANSI colors; auto respects terminal detection and NO_COLOR")
    parser.add_argument("--no-color", dest="color", action="store_const", const="never",
                        help="Alias for --color never")
    parser.add_argument("--palette", choices=("vivid", "light", "ansi"), default="vivid",
                        help="Status palette: vivid RGB for dark terminals, light RGB for light terminals, or bright ANSI fallback")
    parser.add_argument("--sort", choices=("input", "attention"), default="input",
                        help="Preserve input order or list failed/warning services first")
    parser.add_argument("--raw-details", action="store_true",
                        help="Also print original TLS and stored per-probe PQC diagnostics")
    return parser


def validate_args(
    parser: argparse.ArgumentParser,
    args: argparse.Namespace,
    hosts: list[str],
) -> TestsslEngine | None:
    if not hosts and not args.prepare_testssl:
        parser.error("provide at least one hostname, use --file, or use --prepare-testssl")
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    if (
        args.timeout < 1
        or args.scan_timeout < 1
        or args.revocation_timeout < 1
    ):
        parser.error("timeouts must be positive")
    if not 1 <= args.revocation_max_download_mib <= 256:
        parser.error("--revocation-max-download-mib must be between 1 and 256")
    if args.raw_details and args.details == "none":
        parser.error("--raw-details cannot be combined with --details none")
    if args.max_details < 1:
        parser.error("--max-details must be positive")
    if args.no_http:
        if args.http_mode != "auto":
            parser.error("--no-http cannot be combined with --http-mode")
        args.http_mode = "no"

    if args.tls_scan == "off":
        return None

    try:
        return provision_testssl(
            explicit_path=args.testssl,
            cache_dir=Path(args.testssl_cache_dir).expanduser(),
            repository=args.testssl_repository,
            branch=args.testssl_branch,
            update_policy=args.testssl_update,
            require_update=args.require_testssl_update,
        )
    except ScanError as exc:
        parser.error(str(exc))
        return None


def status(value: bool) -> str:
    return "OK" if value else "FAIL"


def finding_sort_key(finding: Finding) -> tuple[int, str, str]:
    return (
        -SECURITY_SEVERITY_ORDER.get(finding.severity, -1),
        finding.section,
        finding.identifier,
    )


def print_details(result: HostResult, args: argparse.Namespace, *, include_success: bool) -> None:
    if result.passed and not result.warnings and not include_success:
        return

    local = result.local
    print(f"\n[{'PASS' if result.passed else 'FAIL'}] {local.host}")
    print(f"  Addresses: {', '.join(local.addresses) if local.addresses else '-'}")
    print(f"  Certificate: CN={local.common_name}; issuer={local.issuer}")
    print(f"  Validity: {local.not_before} to {local.not_after}; days left={local.days_left}")
    service = (
        "HTTP over TLS"
        if local.http_detected is True
        else "generic TLS"
        if local.http_detected is False
        else "-"
    )
    print(f"  Negotiated locally: {local.tls_version}; {local.cipher}")
    print(f"  Detected service: {service}")
    if local.revocation.status != REVOCATION_OFF:
        sources = ", ".join(local.revocation.sources) or "-"
        print(f"  Revocation: {local.revocation.status}; source={sources}")
        if local.revocation.revocation_time:
            print(f"    - Revocation time: {local.revocation.revocation_time}")
        if local.revocation.revocation_reason:
            print(f"    - Revocation reason: {local.revocation.revocation_reason}")
        for detail in local.revocation.details:
            print(f"    - {detail}")

    if result.failures:
        print("  Failures:")
        for failure in dict.fromkeys(result.failures):
            print(f"    - {failure}")

    if result.warnings:
        print("  Warnings:")
        for warning in dict.fromkeys(result.warnings):
            print(f"    - {warning}")

    scan = result.testssl
    if scan is None:
        return

    grades = ", ".join(scan.grades) if scan.grades else "-"
    print(
        f"  Local TLS scan: mode={scan.mode}; grades={grades}; "
        f"worst={scan.worst_grade}; exit={scan.return_code}"
    )

    if scan.grade_reasons:
        print("  Grade cap reasons:")
        for reason in scan.grade_reasons:
            print(f"    - {reason}")

    if scan.grade_warnings:
        print("  Grade warnings:")
        for warning in scan.grade_warnings:
            print(f"    - {warning}")

    threshold = args.detail_severity
    visible = [
        finding
        for finding in scan.security_findings
        if severity_at_least(finding.severity, threshold)
    ]
    visible.sort(key=finding_sort_key)

    if visible:
        print(f"  Findings ({threshold} and higher):")
        for finding in visible[: args.max_details]:
            metadata = ", ".join(value for value in (finding.cve, finding.cwe) if value)
            suffix = f" [{metadata}]" if metadata else ""
            section = f"{finding.section}: " if finding.section else ""
            print(
                f"    - {finding.severity}: {section}{finding.identifier}: "
                f"{finding.text}{suffix}"
            )
        if len(visible) > args.max_details:
            print(f"    - ... {len(visible) - args.max_details} more findings omitted")


    if scan.scanner_warnings:
        print("  Scanner diagnostics:")
        for finding in scan.scanner_warnings[: args.max_details]:
            section = f"{finding.section}: " if finding.section else ""
            print(
                f"    - {section}{finding.identifier}: {finding.text}"
            )
        if len(scan.scanner_warnings) > args.max_details:
            print(
                f"    - ... {len(scan.scanner_warnings) - args.max_details} "
                "more diagnostics omitted"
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
                serialise_finding(item)
                for item in result.testssl.scanner_warnings
            ],
            "ignored_scanner_warnings": [
                serialise_finding(item)
                for item in result.testssl.ignored_scanner_warnings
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


# Explicit allowlists: a name containing 'pq' is not proof of PQ security.
TLS_PQ_GROUPS = ('X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024',
                 'MLKEM768', 'MLKEM1024', 'MLKEM512')
# RFC 10042 hybrid ML-KEM key exchanges; only probe client-supported names.
SSH_MLKEM_KEX = ('mlkem768x25519-sha256', 'mlkem768nistp256-sha256',
                 'mlkem1024nistp384-sha384')
SSH_SNTRUP_KEX = ('sntrup761x25519-sha512', 'sntrup761x25519-sha512@openssh.com')
SSH_PQ_KEX = SSH_MLKEM_KEX + SSH_SNTRUP_KEX
SSH_PQ_SIGS = ('ssh-mldsa44-ed25519', 'ssh-mldsa44-ed25519-cert')
TLS_PQ_SIGS = ('mldsa44', 'mldsa65', 'mldsa87')


def pq_command(command, timeout):
    """Keep diagnostics, including partial output from a timed-out SSH probe."""
    env = dict(os.environ, LC_ALL='C')
    try:
        p = run_command(command, timeout=timeout, input_text='', env=env)
        return p.returncode, p.stdout + '\n' + p.stderr, None
    except subprocess.TimeoutExpired as e:
        def decode(value):
            return value.decode(errors='replace') if isinstance(value, bytes) else (value or '')
        return None, decode(e.stdout) + '\n' + decode(e.stderr), 'timeout'
    except OSError as e:
        return None, '', str(e)


def pq_list(command, timeout):
    rc, out, error = pq_command(command, timeout)
    return set(re.split(r'[:\s,]+', out.lower().strip())) if rc == 0 else set()


def pq_match(pattern, output):
    match = re.search(pattern, output, re.M | re.I)
    return match.group(1).strip() if match else ''


def pq_is_signature(name):
    return bool(re.search(r'(?i)\b(?:ml[-_]?dsa[-_]?(?:44|65|87)|slh[-_]?dsa)', name))


def pq_tls_probe(host, address, port, args, groups=None, sigs=None):
    endpoint = f'[{address}]:{port}' if ':' in address else f'{address}:{port}'
    cmd = [args.pqc_openssl, 's_client', '-connect', endpoint, '-showcerts']
    try:
        import ipaddress
        ipaddress.ip_address(host)
        cmd += ['-verify_ip', host]
    except ValueError:
        cmd += ['-servername', host, '-verify_hostname', host]
    if args.pqc_ca_file:
        cmd += ['-CAfile', args.pqc_ca_file]
    if groups:
        cmd += ['-tls1_3', '-groups', ':'.join(groups)]
    if sigs:
        cmd += ['-sigalgs', ':'.join(sigs)]
    rc, out, error = pq_command(cmd, args.pqc_timeout)
    group = pq_match(r'^Negotiated TLS1\.3 group:\s*(\S+)', out)
    if not group or group == '<NULL>':
        group = pq_match(r'^(?:Peer|Server) Temp Key:\s*([^,\r\n]+)', out)
    protocol = pq_match(r'^\s*Protocol\s*:\s*(\S+)', out)
    cipher = pq_match(r'^New,\s*TLSv[^,]+,\s*Cipher is (\S+)', out) or pq_match(r'^\s*Cipher\s*:\s*(\S+)', out)
    signature = pq_match(r'^Peer signature type:\s*(.+)$', out)
    verified = bool(re.search(r'^\s*Verify return code:\s*0\s*\(ok\)', out, re.M))
    # A mere ServerHello or selected group is NOT a completed handshake.
    complete = rc == 0 and bool(re.search(r'^New,\s*TLSv[^,]+,\s*Cipher is (?!\(NONE\)|0000)\S+', out, re.M)) and bool(cipher and cipher not in ('0000', '(NONE)'))
    chain = []
    if complete:
        for pem in re.findall(r'-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----', out):
            try:
                p = run_command([args.pqc_openssl, 'x509', '-noout', '-text'], timeout=args.pqc_timeout, input_text=pem, env=dict(os.environ, LC_ALL='C'))
                chain.append({'public_key': pq_match(r'^\s*Public Key Algorithm:\s*(.+)$', p.stdout),
                              'issuer_signature': pq_match(r'^\s*Signature Algorithm:\s*(.+)$', p.stdout)})
            except (OSError, subprocess.TimeoutExpired):
                chain.append({'public_key': '', 'issuer_signature': ''})
    diagnostic = error or ((' | '.join(line.strip() for line in out.splitlines() if re.search(r'error:|alert|no shared|verify error', line, re.I))[-600:] or f'handshake/verification not confirmed (exit {rc})') if not complete or not verified else '')
    return dict(complete=complete, group=group, protocol=protocol, cipher=cipher,
                signature=signature, verified=verified and complete, chain=chain,
                diagnostic=diagnostic, return_code=rc)


def pq_ssh_probe(host, address, port, args, kex=None, hostkeys=None):
    # Isolated temporary TOFU only for capability discovery; never change user's
    # known_hosts, send credentials, execute commands, or create forwarding.
    with tempfile.TemporaryDirectory(prefix='pqc-ssh-') as directory:
        kh = str(Path(directory) / 'known_hosts')
        strict = 'yes' if args.pqc_known_hosts else 'accept-new'
        if args.pqc_known_hosts:
            kh = str(Path(args.pqc_known_hosts).expanduser().resolve())
        options = dict(BatchMode='yes', PreferredAuthentications='none',
                       PubkeyAuthentication='no', PasswordAuthentication='no',
                       KbdInteractiveAuthentication='no', GSSAPIAuthentication='no',
                       HostbasedAuthentication='no', IdentityAgent='none',
                       ForwardAgent='no', ClearAllForwardings='yes',
                       ControlMaster='no', ControlPath='none', UpdateHostKeys='no',
                       VerifyHostKeyDNS='no', StrictHostKeyChecking=strict,
                       UserKnownHostsFile=kh, GlobalKnownHostsFile='/dev/null',
                       HostKeyAlias=host if port == 22 else f'[{host}]:{port}',
                       ConnectTimeout=str(args.pqc_timeout), ConnectionAttempts='1')
        if kex:
            options['KexAlgorithms'] = ','.join(kex)
        if hostkeys:
            options['HostKeyAlgorithms'] = ','.join(hostkeys)
        cmd = [args.pqc_ssh, '-F', '/dev/null', '-vv', '-N', '-T', '-p', str(port), '-l', args.pqc_ssh_user]
        for key, value in options.items():
            cmd += ['-o', f'{key}={value}']
        rc, out, error = pq_command(cmd + ['--', address], args.pqc_timeout + 2)
    group = pq_match(r'^debug1: kex: algorithm:\s*(\S+)', out)
    signature = pq_match(r'^debug1: kex: host key algorithm:\s*(\S+)', out)
    complete = bool(re.search(r'^debug1: SSH2_MSG_NEWKEYS received\s*$', out, re.M))
    offer = out.split('peer server KEXINIT proposal', 1)
    offered_kex = pq_match(r'^debug2: KEX algorithms:\s*(.+)$', offer[1]).split(',') if len(offer) == 2 else []
    offered_hostkeys = pq_match(r'^debug2: host key algorithms:\s*(.+)$', offer[1]).split(',') if len(offer) == 2 else []
    diagnostic = '' if complete else (error or ' | '.join(out.strip().splitlines()[-4:])[-600:])
    return dict(complete=complete, group=group, signature=signature,
                verified=bool(args.pqc_known_hosts and complete), offered_kex=offered_kex,
                offered_hostkeys=offered_hostkeys, diagnostic=diagnostic, return_code=rc)


def pq_category(protocol, group):
    name = group.lower()
    if protocol == 'TLS' and name in {s.lower() for s in TLS_PQ_GROUPS}:
        return 'ML-KEM'
    if protocol == 'SSH' and name in SSH_MLKEM_KEX:
        return 'ML-KEM'
    if protocol == 'SSH' and name in SSH_SNTRUP_KEX:
        return 'SNTRUP'
    if name in ('x25519', 'x448', 'p-256', 'p-384', 'p-521', 'dh', 'ecdh', 'rsa', 'secp256r1', 'secp384r1', 'secp521r1') or re.fullmatch(r'(?:curve25519-sha256(?:@libssh\.org)?|curve448-sha512|ecdh-sha2-nistp(?:256|384|521)|diffie-hellman-[a-z0-9-]+|ffdhe[0-9]+|brainpoolp[0-9]+r1(?:tls13)?)', name):
        return 'CLASSICAL'
    return 'UNKNOWN'


def pq_ssh_auth_status(probe):
    if not probe['verified']:
        return 'PQ_SIG_UNVERIFIED'
    # A hybrid host certificate may still rely on a classical CA signature.
    if '-cert' in probe['signature'].lower():
        return 'PQ_SIG_CHAIN_REVIEW'
    return 'PQ_SIG_PINNED'


def pq_scan_endpoint(protocol, host, port, args, capabilities):
    try:
        addresses = resolve_addresses(host, port)
    except OSError as e:
        addresses = []
        dns_error = str(e)
    else:
        dns_error = 'no resolved address'
    if args.one_address:
        addresses = addresses[:1]
    if not addresses:
        return [dict(protocol=protocol, host=host, port=port, address='-', support='UNKNOWN', default='UNKNOWN', authentication='UNKNOWN', fallback='UNKNOWN', diagnostic=dns_error, passed=False)]
    results = []
    for address in addresses:
        if args.progress:
            print(f'[PQC {protocol}] {host}:{port} ({address})', file=sys.stderr)
        if protocol == 'TLS':
            probe = lambda groups=None, sigs=None: pq_tls_probe(host, address, port, args, groups, sigs)
            candidates = [s for s in TLS_PQ_GROUPS if s.lower() in capabilities['tls_groups']]
            signatures = [s for s in TLS_PQ_SIGS if s in capabilities['tls_sigs']]
            classical = [s for s in ('X25519', 'secp256r1', 'secp384r1', 'ffdhe2048') if s.lower() in capabilities['tls_groups']]
        else:
            probe = lambda groups=None, sigs=None: pq_ssh_probe(host, address, port, args, groups, sigs)
            candidates = [s for s in SSH_PQ_KEX if s in capabilities['ssh_kex']]
            signatures = [s for s in SSH_PQ_SIGS if s in capabilities['ssh_keys']]
            classical = [s for s in ('curve25519-sha256', 'curve25519-sha256@libssh.org', 'ecdh-sha2-nistp256', 'diffie-hellman-group14-sha256') if s in capabilities['ssh_kex']]
        default = probe()
        forced = {}
        # Test each group individually; one successful group is enough to pass.
        for group in candidates:
            forced[group] = probe([group])
        successes = [group for group, p in forced.items() if p['complete'] and p['group'].lower() == group.lower()]
        if default['complete'] and pq_category(protocol, default['group']) in ('ML-KEM', 'SNTRUP') and default['group'] not in successes:
            successes.append(default['group'])
        nist = any(pq_category(protocol, g) == 'ML-KEM' for g in successes)
        support = 'ML-KEM' if nist else 'SNTRUP' if successes else 'NOT_PROVEN' if candidates and default['complete'] else 'UNKNOWN'
        fallback_probe = probe(classical) if classical else None
        fallback = 'YES' if fallback_probe and fallback_probe['complete'] and pq_category(protocol, fallback_probe['group']) == 'CLASSICAL' else 'NOT_PROVEN' if fallback_probe else 'UNKNOWN'
        if default['complete'] and pq_category(protocol, default['group']) == 'CLASSICAL':
            fallback = 'YES'
        # Use the same PQ KEX and PQ signature in one handshake; not two unrelated successes.
        pq_auth = None
        if successes and signatures:
            selected = next((g for g in successes if pq_category(protocol, g) == 'ML-KEM'), successes[0])
            pq_auth = probe([selected], signatures)
        authentication = 'UNKNOWN'
        if pq_auth and pq_auth['complete'] and pq_is_signature(pq_auth['signature']):
            if protocol == 'TLS':
                chain = pq_auth['chain']
                authentication = 'PQ_SIG_CHAIN_REVIEW' if pq_auth['verified'] and chain and all(pq_is_signature(c['public_key']) and pq_is_signature(c['issuer_signature']) for c in chain) else 'PQ_SIG_CHAIN_NOT_PROVEN'
            else:
                authentication = pq_ssh_auth_status(pq_auth)
        elif default['complete'] and default['signature']:
            authentication = ('PQ_SIG_CHAIN_REVIEW' if protocol == 'TLS' else pq_ssh_auth_status(default)) if pq_is_signature(default['signature']) else 'CLASSICAL_OBSERVED' if re.search(r'(?i)rsa|ecdsa|ed25519|ed448|dsa', default['signature']) else 'UNKNOWN'
        passed = nist if args.pqc_policy == 'nist' else bool(successes)
        results.append(dict(protocol=protocol, host=host, port=port, address=address,
                            support=support, default=pq_category(protocol, default['group']) if default['complete'] else 'UNKNOWN',
                            authentication=authentication, fallback=fallback,
                            successful_groups=successes, default_probe=default, forced_probes=forced,
                            classical_probe=fallback_probe, pq_auth_probe=pq_auth,
                            diagnostic=default['diagnostic'] or ('client has no recognized PQ KEX' if not candidates and not successes else ''),
                            pq_identity_verified=any(p['complete'] and p['verified'] and p['group'].lower() == g.lower() for g,p in forced.items()) or (default['complete'] and default['verified'] and pq_category(protocol, default['group']) in ('ML-KEM', 'SNTRUP')),
                            passed=passed))
    return results


# Presentation only: the probe results, JSON schema and exit policy are unchanged.
class ReportColor:
    # Four distinct status hues; no red/green gradients. Explicit ASCII
    # markers make colors redundant. Gray is reserved for unavailable/N/A.
    PALETTES = {
        'vivid': {'good': '1;38;2;0;230;118',    # #00E676
                  'warn': '1;38;2;255;255;102', # #FFFF66
                  'bad': '1;38;2;255;64;77',    # #FF404D
                  'info': '1;38;2;56;168;255',  # #38A8FF
                  'unknown': '1;38;2;56;168;255',
                  'muted': '38;2;183;190;200'}, # #B7BEC8
        'light': {'good': '1;38;2;0;128;55',     # #008037
                  'warn': '1;38;2;0;0;0;48;2;255;255;102', # black on #FFFF66
                  'bad': '1;38;2;200;0;25',     # #C80019
                  'info': '1;38;2;0;84;217',    # #0054D9
                  'unknown': '1;38;2;0;84;217',
                  'muted': '38;2;80;90;105'},   # #505A69
        'ansi': {'good': '1;92', 'warn': '1;93', 'bad': '1;91',
                 'info': '1;94', 'unknown': '1;94', 'muted': '90'},
    }
    MARKERS = {'good': '+', 'warn': '!', 'bad': 'X',
               'info': 'i', 'unknown': '?'}

    def __init__(self, mode, palette='vivid'):
        self.codes = {**self.PALETTES[palette], 'heading': '1', 'plain': ''}
        self.enabled = mode == 'always' or (
            mode == 'auto' and sys.stdout.isatty()
            and 'NO_COLOR' not in os.environ and os.environ.get('TERM') != 'dumb'
        )

    def __call__(self, value, tone='plain'):
        # Prevent terminal control sequences in server-supplied data. Keep
        # intentional newlines for multi-line cells; expand tabs to spaces.
        value = re.sub(r'[\x00-\x09\x0b-\x1f\x7f-\x9f]', ' ', str(value))
        code = self.codes[tone]
        return f'\033[{code}m{value}\033[0m' if self.enabled and code else value

    def status(self, value, tone):
        # A hyphen denotes no result / not applicable, not a failed check.
        # Keep markers even when color is disabled or output is redirected.
        value = str(value)
        marker = self.MARKERS.get(tone)
        if marker and value != '-' and value != '?':
            value = f'{marker} {value}'
        return self(value, tone)


PQ_AUTH_DISPLAY = {
    'CLASSICAL_OBSERVED': ('Classical', 'warn'),
    'PQ_SIG_PINNED': ('PQ pinned', 'good'),
    'PQ_SIG_UNVERIFIED': ('PQ unverified', 'warn'),
    'PQ_SIG_CHAIN_REVIEW': ('PQ review', 'warn'),
    'PQ_SIG_CHAIN_NOT_PROVEN': ('PQ chain?', 'warn'),
    'UNKNOWN': ('Unknown', 'unknown'),
}


def report_table(rows, headers):
    if rows:
        print(tabulate(rows, headers=headers, tablefmt='simple_outline',
                       stralign='left', disable_numparse=True))


def report_endpoint(key):
    protocol, host, port = key
    endpoint = f'[{host}]:{port}' if ':' in host else f'{host}:{port}'
    return f'{protocol} {endpoint}'


def report_probe_complete(r):
    probes = [r.get('default_probe'), r.get('classical_probe'), r.get('pq_auth_probe'),
              *r.get('forced_probes', {}).values()]
    return any(p and p.get('complete') for p in probes)


def report_uniform(values, labels, color, *, mixed_tone='warn'):
    values = list(values)
    if not values:
        return color('-', 'muted')
    unique = set(values)
    if len(unique) == 1:
        label, tone = labels.get(values[0], (values[0], 'muted'))
        return color.status(label, tone)
    return color.status('Mixed', mixed_tone)


def report_state(local, pq, args):
    """Return presentation status; WARN does not affect exit status."""
    baseline_fail = local is not None and not local.passed
    pq_unmet = bool(pq) and not all(r['passed'] for r in pq)
    pq_fail = args.pqc == 'require' and pq_unmet
    if baseline_fail or pq_fail:
        sources = '+'.join(name for name, fail in [('TLS', baseline_fail), ('PQ', pq_fail)] if fail)
        return 'FAIL ' + sources
    if (local and local.warnings) or pq_unmet or any(
        r.get('authentication') != 'PQ_SIG_PINNED'
        or r.get('default') not in ('ML-KEM', 'SNTRUP')
        or not r.get('pq_identity_verified')
        for r in pq
    ):
        return 'WARN'
    return 'OK'


def report_access(local, pq, color):
    if local is not None:
        if not local.local.dns:
            return color.status('DNS FAIL', 'bad')
        if not local.local.tcp:
            return color.status('TCP FAIL', 'bad')
    if pq:
        if all(r['address'] == '-' for r in pq):
            return color.status('DNS FAIL', 'bad')
        count = sum(report_probe_complete(r) for r in pq)
        if count == len(pq):
            return color.status('OK', 'good')
        if count:
            return color.status(f'{count}/{len(pq)} KEX', 'warn')
        return color.status('No KEX', 'unknown')
    return color.status('OK', 'good') if local is not None else color.status('-', 'muted')


def report_baseline_cells(result, args, color):
    if result is None:
        return [color('-', 'muted')]*5
    local, scan = result.local, result.testssl
    if local.days_left is None:
        days = color.status('?', 'unknown') if local.tcp else color.status('-', 'muted')
    else:
        days = color.status(f'{local.days_left}d', 'bad' if not local.date_valid or local.days_left < args.warn_days
                     else 'warn' if local.days_left < 60 else 'good')
    cert = color.status('OK', 'good') if local.verified and local.date_valid else color.status('FAIL', 'bad') if local.tcp else color.status('-', 'muted')
    rev = local.revocation.status
    rev_label = {'UNAVAILABLE': 'Unknown', 'NOT_PROVIDED': 'No URI', 'UNKNOWN': 'Unknown', 'OFF': '-'}.get(rev, rev)
    rev_tone = 'good' if rev == 'GOOD' else 'bad' if rev == 'REVOKED' or (args.revocation == 'hard' and rev != 'GOOD') else 'muted' if rev == 'OFF' or not local.tcp else 'unknown'
    if scan is None:
        grade = severity = color.status('-', 'muted')
    else:
        grade = color.status('ERROR', 'bad') if scan.scan_error else color.status(scan.worst_grade, 'good' if grade_meets_minimum(scan.worst_grade, args.min_grade) else 'bad')
        severity = color.status(scan.worst_severity, 'bad' if severity_at_least(scan.worst_severity, args.fail_severity) else 'warn' if scan.worst_severity != '-' else 'muted')
    return [grade, cert, days, color.status(rev_label, rev_tone), severity]


def report_pq_cells(pq, args, color):
    if not pq:
        return [color('-', 'muted')]*3
    support_labels = {
        'ML-KEM': ('ML-KEM', 'good'),
        'SNTRUP': ('SNTRUP', 'good' if args.pqc_policy == 'hybrid' else 'warn'),
        'NOT_PROVEN': ('Not proven', 'bad' if args.pqc == 'require' else 'warn'),
        'UNKNOWN': ('Unknown', 'unknown'),
    }
    default_labels = {'ML-KEM': ('ML-KEM', 'good'), 'SNTRUP': ('SNTRUP', 'good'),
                      'CLASSICAL': ('Classical', 'warn'), 'UNKNOWN': ('Unknown', 'unknown')}
    passed = sum(r['passed'] for r in pq)
    mixed_tone = 'bad' if args.pqc == 'require' and passed != len(pq) else 'warn'
    support = report_uniform((r['support'] for r in pq), support_labels, color,
                             mixed_tone=mixed_tone)
    # Mixed-address deployments must not look fully upgraded.
    if len(pq) > 1:
        support += color(f' {passed}/{len(pq)}', 'good' if passed == len(pq) else 'bad' if args.pqc == 'require' else 'warn')
    return [support, report_uniform((r['default'] for r in pq), default_labels, color),
            report_uniform((r['authentication'] for r in pq), PQ_AUTH_DISPLAY, color)]


def report_short_error(text):
    """Collapse repeated library-specific error strings without changing evidence."""
    text = ' '.join(str(text or '').split())
    low = text.lower()
    if 'timeout' in low or 'timed out' in low:
        return 'timeout'
    alert = re.search(r'alert number\s+(\d+)', low)
    if alert:
        number = alert.group(1)
        return {'40': 'handshake alert 40', '70': 'protocol version alert 70',
                '71': 'insufficient security alert 71', '80': 'internal error alert 80'}.get(number, f'TLS alert {number}')
    for needle, label in [('connection refused', 'connection refused'),
                          ('no route to host', 'no route to host'),
                          ('network is unreachable', 'network unreachable'),
                          ('no matching key exchange method', 'no matching KEX'),
                          ('no matching host key type', 'no matching host key'),
                          ('no shared', 'no shared algorithm'),
                          ('host key verification failed', 'host key verification failed'),
                          ('certificate verify failed', 'certificate verification failed'),
                          ('verify error', 'certificate verification error')]:
        if needle in low:
            return label
    if 'handshake failure' in low:
        return 'handshake failure'
    if 'protocol version' in low:
        return 'protocol version error'
    if not text:
        return 'handshake not completed'
    # Unknown diagnostics: retain readable evidence, remove volatile prefix.
    text = re.sub(r'\b[0-9A-Fa-f]{12,}:error:', 'error:', text)
    return text[:140] + ('...' if len(text) > 140 else '')


def report_forced_outcome(r, color):
    forced = r.get('forced_probes', {})
    if not forced:
        return color.status('Not run', 'muted')
    confirmed = sum(bool(p.get('complete') and p.get('group', '').lower() == name.lower())
                    for name, p in forced.items())
    reasons = {}
    for name, p in forced.items():
        if p.get('complete') and p.get('group', '').lower() == name.lower():
            continue
        reason = 'different group selected' if p.get('complete') else report_short_error(p.get('diagnostic'))
        reasons[reason] = reasons.get(reason, 0) + 1
    count_text = f'{confirmed}/{len(forced)} confirmed'
    # Fit the common all-failed case into one short cell.
    if not confirmed and len(reasons) == 1:
        reason, count = next(iter(reasons.items()))
        return color.status(report_wrap(f'0/{len(forced)}; {count}x {reason}', 34), 'warn')
    lines = [color.status(count_text, 'good' if confirmed else 'warn')]
    lines.extend(color(report_wrap(f'{count}x {reason}', 34), 'muted') for reason, count in reasons.items())
    return '\n'.join(lines)


def report_wrap(value, width):
    import textwrap
    return '\n'.join(textwrap.fill(line, width=width, break_long_words=True,
                                   break_on_hyphens=False) for line in str(value).splitlines())


def report_notes(local, pq, args):
    """One set of actionable findings per endpoint, not one block per probe."""
    notes = []
    if local:
        l = local.local
        # DNS and TCP failures make the downstream certificate checks unavailable.
        # Keep the underlying failure list intact in JSON and raw output.
        if not l.dns:
            notes.append(('FAIL', 'DNS resolution failed'))
        elif not l.tcp:
            notes.append(('FAIL', f'TCP port {l.port} not reachable; certificate and TLS checks unavailable'))
        else:
            notes.extend(('FAIL', f) for f in dict.fromkeys(local.failures))
            notes.extend(('WARN', w) for w in dict.fromkeys(local.warnings))
        scan = local.testssl
        if scan:
            notes.extend(('WARN', w) for w in dict.fromkeys(scan.grade_reasons + scan.grade_warnings))
            findings = sorted((f for f in scan.security_findings
                               if severity_at_least(f.severity, args.detail_severity)), key=finding_sort_key)
            notes.extend((f.severity, f'{f.identifier}: {f.text}' +
                          (f' [{", ".join(v for v in (f.cve, f.cwe) if v)}]' if f.cve or f.cwe else ''))
                         for f in findings[:args.max_details])
            if len(findings) > args.max_details:
                notes.append(('INFO', f'{len(findings) - args.max_details} more findings; see JSON'))
            notes.extend(('WARN', f'{f.identifier}: {f.text}') for f in scan.scanner_warnings[:args.max_details])
        if args.details == 'all':
            notes.append(('INFO', f'Local TLS: {l.tls_version}; cipher={l.cipher}'))
            if not args.no_ping:
                notes.append(('INFO', f'ICMP: {status(l.ping)}; DNS: {status(l.dns)}; TCP: {status(l.tcp)}'))
        if args.details == 'all' or not local.passed or local.warnings:
            if l.cname != '-':
                notes.append(('INFO', f'CNAME: {l.cname}'))
            if l.days_left is not None:
                notes.append(('INFO', f'Certificate expires {l.not_after} ({l.days_left} days)'))
    if pq:
        passed = sum(r['passed'] for r in pq)
        if passed != len(pq):
            tone = 'FAIL' if args.pqc == 'require' else 'WARN'
            notes.append((tone, f'PQC {args.pqc_policy} KEX policy: {passed}/{len(pq)} addresses meet policy'))
        if any(r['support'] == 'UNKNOWN' for r in pq):
            notes.append(('WARN', 'PQC capability inconclusive on at least one address'))
        if any(r['default'] == 'CLASSICAL' for r in pq) and passed:
            notes.append(('WARN', 'Classical KEX negotiated by default on at least one address'))
        if any(r['authentication'] == 'CLASSICAL_OBSERVED' for r in pq):
            notes.append(('WARN', 'Classical server signature observed; PQ authentication not demonstrated'))
        if any(r['authentication'].startswith('PQ_SIG_') and r['authentication'] != 'PQ_SIG_PINNED' for r in pq):
            notes.append(('WARN', 'PQ server signature observed; trust chain or identity requires review'))
        if passed and any(r['passed'] and not r.get('pq_identity_verified') for r in pq):
            notes.append(('WARN', 'PQ KEX demonstrated without verified peer identity on at least one address'))
    return list(dict.fromkeys(notes))


def print_report_legend(color, args, *, baseline, pq):
    # Keep this before the first table, including --details none output.
    print(color('  LEGEND', 'heading'))
    print('  ' + '  |  '.join([
        color.status('OK / confirmed', 'good'),
        color.status('Warning / advisory', 'warn'),
        color.status('FAIL / policy violation', 'bad'),
    ]))
    print('  ' + '  |  '.join([
        color.status('Information', 'info'),
        color.status('Unknown / inconclusive', 'unknown'),
        color('- Not checked / not applicable', 'muted'),
    ]))
    print('  Access      DNS/TCP and, when enabled, handshake availability.')
    if baseline:
        print(f'  Grade       SSL-Labs-like TLS grade from testssl.sh; minimum {args.min_grade}.')
        print('  Cert / Life Valid certificate chain and hostname; remaining lifetime (days).')
        print(f'              FAIL below {args.warn_days}d; advisory below 60d when not failing.')
        print(f'  Rev / Worst CA revocation status ({args.revocation}); highest actionable testssl.sh finding.')
        print(f'              Findings at or above {args.fail_severity} fail the TLS policy.')
        print('              Local certificate checks do not cover each address separately.')
    if pq:
        acceptable = 'ML-KEM' if args.pqc_policy == 'nist' else 'ML-KEM or SNTRUP'
        enforcement = 'required (unmet => FAIL PQ)' if args.pqc == 'require' else 'advisory only'
        scope = 'one selected address per service' if args.one_address else 'all resolved addresses per service'
        print(f'  PQ KEX      Successful forced/default PQ handshake; {acceptable} {enforcement}.')
        print(f'              Scope: {scope}. Mixed = differing results; x/y addresses meet policy.')
        print('              Not proven = no successful PQ handshake; Unknown = inconclusive.')
        print('  Default KEX Algorithm negotiated without forcing a KEX; Classical = classical KEX observed.')
        print('  Srv auth    Observed server signature / trust: Classical, PQ pinned, PQ review/chain?,')
        print('              PQ unverified or Unknown. Not a full PQ trust-chain or user-authentication test.')
        print('              PQ KEX is not PQ authentication; missing proof is not proof of absence.')
    print('  Result      OK = configured checks pass (individual advisory cells may remain);')
    print('              WARN = advisory; FAIL TLS/PQ = unmet configured policy, exit code 1.')
    print()


def print_security_report(results, pq_results, args):
    color = ReportColor(args.color, args.palette)
    # Merge by service identity, never by CNAME or IP (virtual hosts may differ).
    local_map = {('TLS', r.local.host, r.local.port): r for r in results}
    pq_map = {}
    for r in pq_results:
        pq_map.setdefault((r['protocol'], r['host'], r['port']), []).append(r)
    keys = list(dict.fromkeys([*local_map, *pq_map]))
    if not keys:
        return
    states = {k: report_state(local_map.get(k), pq_map.get(k, []), args) for k in keys}
    if args.sort == 'attention':
        keys.sort(key=lambda k: 0 if states[k].startswith('FAIL') else 1 if states[k] == 'WARN' else 2)
    state_tone = lambda s: 'bad' if s.startswith('FAIL') else 'warn' if s == 'WARN' else 'good'
    fail = sum(s.startswith('FAIL') for s in states.values())
    warn = sum(s == 'WARN' for s in states.values())
    print(color(f'\nSECURITY OVERVIEW  |  {len(keys)} services', 'heading'))
    print_report_legend(color, args, baseline=bool(results), pq=bool(pq_results))
    print('  ' + '   '.join([color.status(f'{len(keys)-fail-warn} OK', 'good'), color.status(f'{warn} WARN', 'warn'), color.status(f'{fail} FAIL', 'bad')]))
    headers = ['Service', 'Access']
    if results:
        headers += ['Grade', 'Cert', 'Life', 'Rev', 'Worst']
    if pq_results:
        headers += ['PQ KEX', 'Default KEX', 'Srv auth']
    headers.append('Result')
    rows = []
    for k in keys:
        local, pq = local_map.get(k), pq_map.get(k, [])
        row = [color(report_endpoint(k)), report_access(local, pq, color)]
        if results:
            row.extend(report_baseline_cells(local, args, color))
        if pq_results:
            row.extend(report_pq_cells(pq, args, color))
        row.append(color.status(states[k], state_tone(states[k])))
        rows.append(row)
    report_table(rows, headers)
    if pq_results:
        passed = sum(r['passed'] for r in pq_results)
        unknown = sum(r['support'] == 'UNKNOWN' for r in pq_results)
        not_proven = sum(r['support'] == 'NOT_PROVEN' for r in pq_results)
        print('  PQ KEX policy (' + args.pqc_policy + ', ' + args.pqc + '): ' +
              color(f'{passed}/{len(pq_results)} address checks meet policy', 'good' if passed == len(pq_results) else 'bad' if args.pqc == 'require' else 'warn') +
              f'; {not_proven} not proven, {unknown} inconclusive.')
    if args.details == 'none':
        return
    selected = [k for k in keys if args.details == 'all' or states[k] != 'OK']
    if not selected:
        return
    if pq_results:
        print(color('\nCRYPTOGRAPHIC DETAILS  |  per address', 'heading'))
        print('  Confirmed PQ groups = successful KEX; PQ probes = confirmed/attempted forced KEX.')
        print('  Identity = conventional peer trust on that handshake, not a fully PQ trust chain or SSH user authentication.')
        print('  Classic KEX = demonstrated classical fallback; Not proven does not establish a PQ-only configuration.')
        detail_rows = []
        for k in selected:
            for r in pq_map.get(k, []):
                d = r.get('default_probe') or {}
                auth = r.get('pq_auth_probe') or {}
                group = d.get('group') if d.get('complete') else None
                sig = d.get('signature') if d.get('complete') else None
                category = r['default']
                signature = color.status(report_wrap(sig or '-', 25), 'good' if sig and pq_is_signature(sig) and d.get('verified') and r['authentication'] == 'PQ_SIG_PINNED' else 'warn' if sig else 'muted')
                if auth.get('complete') and auth.get('signature') and auth.get('signature') != sig:
                    signature += '\n' + color.status(report_wrap('PQ: ' + auth['signature'], 25), 'good' if r['authentication'] == 'PQ_SIG_PINNED' and auth.get('verified') else 'warn')
                successful = r.get('successful_groups', [])
                pq_groups = '\n'.join(color.status(report_wrap(g, 25), 'good') for g in successful) or color('-', 'muted')
                trust = color.status('Default OK', 'good') if d.get('verified') else color.status('Default unknown', 'unknown')
                if successful:
                    trust += '\n' + (color.status('PQ KEX OK', 'good') if r.get('pq_identity_verified') else color.status('PQ KEX unverified', 'warn'))
                if r.get('fallback') == 'YES':
                    fallback = color.status('Yes', 'info')
                else:
                    fallback = color.status('Not proven' if r.get('fallback') == 'NOT_PROVEN' else 'Unknown', 'unknown')
                outcome = report_forced_outcome(r, color)
                if not d.get('complete'):
                    outcome += '\n' + color(report_wrap('Default: ' + report_short_error(r.get('diagnostic')), 32), 'warn')
                # Wrap each individual diagnostic before applying ANSI.
                detail_rows.append([color(report_endpoint(k)), color(r['address']),
                                    color.status(report_wrap(group or '-', 25), 'good' if category in ('ML-KEM', 'SNTRUP') else 'warn' if category == 'CLASSICAL' else 'unknown'),
                                    signature, pq_groups, trust, fallback, outcome])
        report_table(detail_rows, ['Service', 'IP', 'Default KEX', 'Server signature', 'Confirmed PQ groups', 'Identity', 'Classic KEX', 'PQ probes'])

    else:
        print(color('\nTLS DETAILS', 'heading'))
        report_table([[color(report_endpoint(k)), color('\n'.join(local_map[k].local.addresses) or '-'),
                       color(local_map[k].local.cname), color(local_map[k].local.tls_version),
                       color(local_map[k].local.cipher), color(local_map[k].local.not_after)]
                      for k in selected if k in local_map], ['Service', 'IP', 'CNAME', 'TLS', 'Cipher', 'Expires'])
    print(color('\nFINDINGS & DIAGNOSTICS', 'heading'))
    width = max(45, min(100, shutil.get_terminal_size((140, 24)).columns - 55))
    note_rows = []
    for k in selected:
        notes = report_notes(local_map.get(k), pq_map.get(k, []), args)
        if notes:
            lines = []
            for level, text in notes:
                tone = 'bad' if level in ('FAIL', 'HIGH', 'CRITICAL') else 'warn' if level in ('WARN', 'MEDIUM', 'LOW') else 'info'
                lines.append(color(report_wrap(f'{level}: {text}', width), tone))
            note_rows.append([color(report_endpoint(k)), '\n'.join(lines)])
    if note_rows:
        report_table(note_rows, ['Service', 'Findings / action needed'])
    else:
        print('  No additional findings.')
    if args.raw_details:
        print(color('\nRAW DIAGNOSTICS  |  original detailed output', 'heading'))
        for r in results:
            if ('TLS', r.local.host, r.local.port) in selected:
                print_details(r, args, include_success=True)
        # Raw diagnostics include the original per-probe error and chain data.
        for k in selected:
            for r in pq_map.get(k, []):
                print(f'\n{report_endpoint(k)} ({r["address"]})')
                print(json.dumps(r, indent=2, sort_keys=True, ensure_ascii=True))


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    hosts = load_hostnames(args.hostnames, args.file)
    if not 1 <= args.ssh_port <= 65535 or args.pqc_timeout < 1:
        parser.error("invalid SSH port or PQC timeout")
    if args.pqc == "off" and (args.ssh or args.ssh_only or args.ssh_host or args.pqc_only):
        parser.error("SSH/PQC-only options require PQC scanning")
    if args.prepare_testssl and (args.ssh_only or args.pqc_only):
        parser.error("--prepare-testssl cannot be combined with PQC-only modes")
    ssh_hosts = load_hostnames((hosts if args.ssh or args.ssh_only else []) + args.ssh_host, None)
    if not hosts and not ssh_hosts and not args.prepare_testssl:
        parser.error("provide at least one target")
    tls_hosts = [] if args.ssh_only else hosts
    original_hosts = [] if args.pqc_only or args.ssh_only else tls_hosts
    if not original_hosts and not args.prepare_testssl:
        args.tls_scan = "off"
    testssl_engine = validate_args(parser, args, hosts or ssh_hosts)
    testssl_path = testssl_engine.path if testssl_engine else None

    if args.prepare_testssl:
        if testssl_engine is None:
            parser.error("--prepare-testssl requires TLS scanning to be enabled")
        commit = (
            testssl_engine.commit[:12]
            if testssl_engine.commit not in {"", "-"}
            else "-"
        )
        state = "updated" if testssl_engine.updated else "current"
        print(f"testssl.sh status:  {state}")
        print(f"testssl.sh version: {testssl_engine.version}")
        print(f"testssl.sh branch:  {testssl_engine.branch}")
        print(f"testssl.sh commit:  {commit}")
        print(f"testssl.sh path:    {testssl_engine.path}")
        if testssl_engine.update_warning:
            print(f"warning: {testssl_engine.update_warning}", file=sys.stderr)
        return 0

    if testssl_engine and testssl_engine.update_warning:
        print(f"[testssl.sh] WARNING: {testssl_engine.update_warning}", file=sys.stderr)
    elif args.progress and testssl_engine:
        commit = (
            testssl_engine.commit[:12]
            if testssl_engine.commit not in {"", "-"}
            else "-"
        )
        state = "updated" if testssl_engine.updated else "current"
        print(
            f"[testssl.sh] {state}: {testssl_engine.version}; "
            f"branch={testssl_engine.branch}; commit={commit}",
            file=sys.stderr,
        )

    rating_only_supported = bool(
        testssl_path and testssl_supports_rating_only(testssl_path)
    )
    if (
        args.progress
        and args.tls_scan == "rating"
        and testssl_path
        and not rating_only_supported
    ):
        print(
            "[testssl.sh] --rating-only is unavailable; using the full scan as fallback",
            file=sys.stderr,
        )

    keep_json_dir = Path(args.keep_testssl_json) if args.keep_testssl_json else None
    results: list[HostResult] = []
    revocation_cache = RevocationCache()

    for host in original_hosts:
        if args.progress:
            print(f"[local] {host}:{args.port}", file=sys.stderr)
        local = check_local(
            host,
            args.port,
            timeout=args.timeout,
            do_ping=not args.no_ping,
            revocation_mode=args.revocation,
            revocation_timeout=args.revocation_timeout,
            revocation_max_download_bytes=(
                args.revocation_max_download_mib * 1024 * 1024
            ),
            revocation_cache=revocation_cache,
        )

        scan: TestsslResult | None = None
        if args.tls_scan != "off" and local.dns and local.tcp:
            if args.progress:
                print(
                    f"[testssl.sh:{args.tls_scan}] {host}:{args.port}",
                    file=sys.stderr,
                )
            assert testssl_path is not None
            if args.http_mode == "yes":
                assume_http = True
            elif args.http_mode == "no":
                assume_http = False
            else:
                assume_http = local.http_detected is True

            if args.progress:
                detected = "HTTP" if assume_http else "generic TLS"
                print(
                    f"[service] {host}:{args.port}: {detected}",
                    file=sys.stderr,
                )

            scan = run_testssl(
                host,
                args.port,
                testssl_path=testssl_path,
                mode=args.tls_scan,
                timeout=args.scan_timeout,
                assume_http=assume_http,
                one_address=args.one_address,
                keep_json_dir=keep_json_dir,
                rating_only_supported=rating_only_supported,
            )

        results.append(evaluate_host(local, scan, args))

    pq_results = []
    capabilities = {}
    if args.pqc != "off":
        if tls_hosts:
            capabilities.update(tls_groups=pq_list([args.pqc_openssl, "list", "-tls1_3", "-tls-groups"], args.pqc_timeout), tls_sigs=pq_list([args.pqc_openssl, "list", "-tls-signature-algorithms"], args.pqc_timeout))
        if ssh_hosts:
            capabilities.update(ssh_kex=pq_list([args.pqc_ssh, "-Q", "kex"], args.pqc_timeout), ssh_keys=pq_list([args.pqc_ssh, "-Q", "HostKeyAlgorithms"], args.pqc_timeout))
        for host in tls_hosts:
            pq_results.extend(pq_scan_endpoint("TLS", host, args.port, args, capabilities))
        for host in ssh_hosts:
            pq_results.extend(pq_scan_endpoint("SSH", host, args.ssh_port, args, capabilities))
    print_security_report(results, pq_results, args)
    if args.json:
        payload = {
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "scanner": {
                "engine": "testssl.sh" if args.tls_scan != "off" else "local-only",
                "testssl_path": testssl_path,
                "testssl_source": testssl_engine.source if testssl_engine else None,
                "testssl_version": testssl_engine.version if testssl_engine else None,
                "testssl_commit": testssl_engine.commit if testssl_engine else None,
                "testssl_branch": testssl_engine.branch if testssl_engine else None,
                "testssl_repository": testssl_engine.repository if testssl_engine else None,
                "testssl_updated": testssl_engine.updated if testssl_engine else False,
                "testssl_update_warning": (
                    testssl_engine.update_warning if testssl_engine else None
                ),
                "testssl_update_policy": args.testssl_update,
                "mode": args.tls_scan,
                "min_grade": args.min_grade,
                "fail_severity": args.fail_severity,
                "fail_on_scan_warning": args.fail_on_scan_warning,
                "http_mode": args.http_mode,
                "revocation_policy": args.revocation,
                "revocation_timeout": args.revocation_timeout,
                "revocation_max_download_mib": args.revocation_max_download_mib,
                "ca_revocation_network_access": args.revocation != "off",
                "phone_out": args.revocation != "off",
            },
            "results": [serialise_result(result) for result in results],
            "pqc": {"policy": args.pqc_policy, "mode": args.pqc,
                    "client_capabilities": {k: sorted(v) for k, v in capabilities.items()},
                    "results": pq_results},
        }
        Path(args.json).write_text(
            json.dumps(payload, indent=2, sort_keys=True),
            encoding="utf-8",
        )

    return 0 if all(result.passed for result in results) and (args.pqc != "require" or all(r["passed"] for r in pq_results)) else 1


if __name__ == "__main__":
    raise SystemExit(main())
