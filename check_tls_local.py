#!/usr/bin/env python3
"""Fast, local TLS configuration checks with SSL-Labs-like grading.

The script keeps the original reachability and certificate checks and uses
`testssl.sh` as the local TLS scan engine. No SSL Labs API is used and no scan
result is sent to a third party.

By default, the leaf certificate is also checked against the issuing CA's
signed CRL and/or a signed OCSP response. CRL retrieval does not disclose the
checked certificate. A direct OCSP request necessarily discloses its issuer
and serial number to the CA. Use --revocation off to disable these requests.

Unless --testssl is supplied, the script maintains a versioned checkout of the
official testssl.sh 3.3dev branch in the user's cache. It checks for updates on
every invocation, validates a new checkout, and activates it atomically.

Version 2.6 combines certificate checks, testssl.sh, TLS and SSH key exchange
tests and separate P-256 findings in English admin reports. No compulsory Python
dependencies outside the standard library. Optional cryptography >=42 constructs
an independent local TLS trust path. Use --demo or --check-tools offline.
The default exit policy is compatible with 2.5.2. Use --strict for reporting
gaps, classical risks and identity failures too. See --help and README.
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
from functools import lru_cache
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

SCRIPT_VERSION = "2.6.1"
BASE_OPENSSL = "openssl"
DEFAULT_USER_AGENT = f"check_tls_local/{SCRIPT_VERSION}"

try:
    import fcntl
except ImportError:  # pragma: no cover - Unix is the primary target.
    fcntl = None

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
        errors="replace",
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
        BASE_OPENSSL,
        "s_client",
        "-connect",
        f"[{host}]:{port}" if ":" in host else f"{host}:{port}",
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
        BASE_OPENSSL,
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
            [BASE_OPENSSL, "x509", "-noout", *arguments],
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
                BASE_OPENSSL,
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
                BASE_OPENSSL,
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
        BASE_OPENSSL,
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
                BASE_OPENSSL,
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
        BASE_OPENSSL,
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
    skip_http: bool = False,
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
    except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        result.errors.append(str(exc))

    if result.verified and not skip_http:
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

        command.append(f"[{host}]:{port}" if ":" in host else f"{host}:{port}")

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
    class EndpointOption(argparse.Action):
        """Remember explicit options, even if their value matches a default."""
        def __call__(self, parser, namespace, values, option_string=None):
            setattr(namespace, self.dest, values)
            namespace.endpoint_option = option_string

    parser = argparse.ArgumentParser(
        usage="%(prog)s [options] [host ...]",
        description="Check direct TLS services and SSH. Try --demo or --check-tools offline.",
        epilog="Example  %(prog)s --pqc-only --services https,pop3s,ssh -f hosts --html report.html",
        add_help=False,
    )
    parser.add_argument('-h', '--help', action='help', help='Show this help message and exit')
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {SCRIPT_VERSION}",
        help='Show the version number and exit',
    )
    parser.add_argument(
        "--prepare-testssl",
        action="store_true",
        help='Set up testssl.sh and show the active version',
    )
    parser.add_argument("hostnames", nargs="*", help='Hostnames or IP addresses without a protocol or port')
    parser.add_argument("-f", "--file", help='Read one target per line. Comments start with #')
    parser.add_argument("--services", metavar="LIST", action="append", default=[],
                        help="Check only the listed services on every host, e.g. https,https:8443,pop3s,ssh:2222. "
                             "Defaults are https:443, pop3s:995, imaps:993, smtps:465, ldaps:636 and ssh:22. "
                             "Use tls:PORT for other direct TLS services. Repeat as needed. No STARTTLS or login tests.")
    parser.add_argument("-p", "--port", type=int, default=443, action=EndpointOption, help='Port for HTTPS or another TLS service (default 443)')
    parser.add_argument("--timeout", type=int, default=5, help='Connection timeout for baseline checks in seconds (default 5)')
    parser.add_argument("--warn-days", type=int, default=30, help='Fail the baseline check if the certificate has fewer than this many days left (default 30)')
    parser.add_argument("--no-ping", action="store_true", help='Skip the ping check')
    parser.add_argument(
        "--revocation",
        choices=("off", "soft", "hard"),
        default="soft",
        help=(
            'Check for revoked certificates. soft allows an unknown status, hard requires confirmation, and off skips requests to the issuer.'
        ),
    )
    parser.add_argument(
        "--revocation-timeout",
        type=int,
        default=10,
        help='Timeout per request to the issuer in seconds (default 10)',
    )
    parser.add_argument(
        "--revocation-max-download-mib",
        type=int,
        default=32,
        help='Maximum size of each downloaded revocation list or certificate in MiB (default 32)',
    )

    parser.add_argument(
        "--tls-scan",
        choices=("off", "rating", "full"),
        default="rating",
        help='Use testssl.sh for grading (rating), run a full scan (full), or skip it (off). Local baseline checks still run.',
    )
    parser.add_argument(
        "--testssl",
        help=(
            'Use an existing testssl.sh installation and skip automatic downloads'
        ),
    )
    parser.add_argument(
        "--testssl-update",
        choices=("always", "daily", "never"),
        default="always",
        help='How often to check for testssl.sh updates (default always)',
    )
    parser.add_argument(
        "--testssl-branch",
        default=DEFAULT_TESTSSL_BRANCH,
        help='Git branch for testssl.sh (default 3.3dev)',
    )
    parser.add_argument(
        "--testssl-repository",
        default=DEFAULT_TESTSSL_REPOSITORY,
        help='Git repository to download and run testssl.sh from',
    )
    parser.add_argument(
        "--testssl-cache-dir",
        default=str(default_testssl_cache_dir()),
        help='Local cache directory for testssl.sh',
    )
    parser.add_argument(
        "--require-testssl-update",
        action="store_true",
        help=(
            'Stop if the testssl.sh update fails'
        ),
    )
    parser.add_argument(
        "--scan-timeout",
        type=int,
        default=600,
        help='Timeout for testssl.sh per host in seconds (default 600)',
    )
    parser.add_argument(
        "--min-grade",
        choices=tuple(GRADE_ORDER),
        default="A",
        help='Minimum grade for the baseline check (default A)',
    )
    parser.add_argument(
        "--fail-severity",
        choices=("MEDIUM", "HIGH", "CRITICAL"),
        default="HIGH",
        help='Fail the baseline check for findings at or above this severity (default HIGH)',
    )
    parser.add_argument(
        "--one-address",
        action="store_true",
        help='Check only the first address for each host. By default, check all resolved addresses.',
    )
    parser.add_argument(
        "--http-mode",
        action=EndpointOption,
        choices=("auto", "yes", "no"),
        default="auto",
        help=(
            'Detect web services (auto), force HTTP checks (yes), or skip local HTTP detection (no)'
        ),
    )
    parser.add_argument(
        "--no-http",
        action="store_true",
        help='Short for --http-mode no',
    )
    parser.add_argument(
        "--fail-on-scan-warning",
        action="store_true",
        help=(
            'Fail the baseline check if testssl.sh reports a relevant warning'
        ),
    )
    parser.add_argument(
        "--details",
        choices=("errors", "all", "none"),
        default=None,
        help='Show details for services that need attention (errors), all results (all), or just the overview (none)',
    )
    parser.add_argument(
        "--detail-severity",
        choices=("LOW", "MEDIUM", "HIGH", "CRITICAL"),
        default="MEDIUM",
        help='Minimum severity for the findings list (default MEDIUM)',
    )
    parser.add_argument(
        "--max-details",
        type=int,
        default=40,
        help='Maximum number of detailed findings per host (default 40)',
    )
    parser.add_argument(
        "--keep-testssl-json",
        metavar="DIR",
        help='Keep the original testssl.sh report for each host',
    )
    parser.add_argument(
        "--json",
        metavar="FILE",
        help='Save a machine-readable report with measurements and assessments',
    )
    parser.add_argument(
        "--progress",
        action="store_true",
        help='Write progress for each host to standard error',
    )
    parser.add_argument("--pqc", choices=("off", "report", "require"), default="require", help='Require post-quantum key exchange (require), report results only (report), or skip these checks including P-256 (off)')
    parser.add_argument("--pqc-policy", choices=("nist", "hybrid"), default="nist", help='nist requires ML-KEM. hybrid also accepts SNTRUP for SSH. These policies do not certify compliance.')
    parser.add_argument("--ssh", action="store_true", help='Also check SSH for all targets')
    parser.add_argument("--ssh-only", action="store_true", help='Check SSH only')
    parser.add_argument("--ssh-host", action="append", default=[], help='Add an SSH target. Repeat for multiple hosts.')
    parser.add_argument("--ssh-port", type=int, default=22, action=EndpointOption, help='SSH port (default 22)')
    parser.add_argument("--pqc-only", action="store_true", help='Run only connection and cryptography checks. Skip testssl.sh and revocation requests.')
    parser.add_argument("--pqc-timeout", type=int, default=8, help='Timeout per test connection in seconds (default 8)')
    parser.add_argument("--pqc-openssl", default=None, help="OpenSSL executable for certificate and TLS checks. On macOS, the default favors Homebrew openssl@3.")
    parser.add_argument("--pqc-ssh", default="ssh", help='OpenSSH client for these checks (default ssh from PATH)')
    parser.add_argument("--pqc-ca-file", help='PEM file with trusted roots for the additional TLS checks')
    parser.add_argument("--pqc-known-hosts", help='Trusted known_hosts file for SSH. Without it, the server identity remains unverified.')
    parser.add_argument("--pqc-ssh-user", default="pqc-probe", help='Username for SSH checks without credentials (default pqc-probe)')
    parser.add_argument("--color", choices=("auto", "always", "never"), default="auto",
                        help='Use color automatically, always, or never. The auto setting respects NO_COLOR.')
    parser.add_argument("--no-color", dest="color", action="store_const", const="never",
                        help='Disable color')
    parser.add_argument("--palette", choices=("vivid", "light", "ansi"), default="vivid",
                        help='Use vivid colors on dark backgrounds (vivid), colors for light backgrounds (light), or standard ANSI colors (ansi)')
    parser.add_argument("--sort", choices=("input", "attention"), default="input",
                        help='Keep the input order (input) or show the most important findings first (attention)')
    parser.add_argument("--raw-details", action="store_true",
                        help='Also show the raw measurements')
    parser.add_argument("--from-json", metavar="FILE", help="View a saved 2.6.0 or 2.6.1 report offline and choose which tables to show")
    parser.add_argument("--tables", metavar="LIST", action="append", default=[],
                        help="Show detail tables in the given order, such as pq,p256,cert. Repeat as needed. Selected tables include all services by default.")
    parser.add_argument("--list-tables", action="store_true", help="List table names and descriptions offline")
    parser.add_argument("--html", metavar="FILE", help="Save a local HTML report with no external resources")
    parser.add_argument("--width", type=int, help="Terminal width in characters, from 60 to 210")
    parser.add_argument("--demo", action="store_true", help="Show a sample report with fictional data offline")
    parser.add_argument("--check-tools", action="store_true", help="Show local tools and supported algorithms offline")
    parser.add_argument("--strict", action="store_true", help="Also exit with code 1 if a service needs action, a planned change, or further checks")
    return parser


def parse_services(args, parser):
    """Return an ordered mapping of port to service label before any network I/O."""
    if not args.services:
        return {}
    conflicts = ('ssh', 'ssh_only', 'ssh_host', 'no_http', 'prepare_testssl',
                 'demo', 'list_tables', 'check_tools', 'from_json')
    option = getattr(args, 'endpoint_option', None) or next(
        ('--' + name.replace('_', '-') for name in conflicts if getattr(args, name)), None)
    if option:
        parser.error(f"--services cannot be combined with {option}")
    defaults = {'HTTPS': 443, 'POP3S': 995, 'IMAPS': 993, 'SMTPS': 465,
                'LDAPS': 636, 'SSH': 22, 'TLS': None}
    services = {}
    for group in args.services:
        for item in group.split(','):
            label, sep, value = item.strip().upper().partition(':')
            if label not in defaults:
                parser.error(f"invalid --services entry {item!r}. Choose https, pop3s, imaps, smtps, ldaps, ssh or tls:PORT. STARTTLS is not supported.")
            if not sep and defaults[label] is None:
                parser.error("generic TLS needs a port, e.g. --services tls:8443")
            if sep and not re.fullmatch(r'[0-9]{1,5}', value):
                parser.error(f"invalid port in --services entry {item!r}. Use a number from 1 to 65535.")
            port = int(value) if sep else defaults[label]
            if not 1 <= port <= 65535:
                parser.error(f"port out of range in --services entry {item!r}. Use 1 to 65535.")
            if port in services and services[port] != label:
                parser.error(f"--services assigns both {services[port]} and {label} to port {port}")
            services[port] = label
    if 'SSH' in services.values() and args.pqc == 'off':
        parser.error("SSH checks require --pqc report or --pqc require")
    return services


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



# Public keys describe the certificate holders. The issuer's signature on a
# certificate is a separate object and does not identify a holder's curve.


def _tls_pems(out):
    # Restrict s_client output to its -showcerts section, excluding application
    # data and the duplicate "Server certificate" description. Also accept PEM.
    section = re.split(r'(?m)^Certificate chain\s*$', out, maxsplit=1)[-1]
    section = re.split(r'(?m)^---\s*$', section, maxsplit=1)[0]
    return tuple(re.findall(r'(?ms)^-----BEGIN CERTIFICATE-----\r?\n.*?^-----END CERTIFICATE-----\r?$', section))


def _cert_curve(value):
    return {
        'prime256v1': 'P-256', 'secp256r1': 'P-256', 'p-256': 'P-256',
        '1.2.840.10045.3.1.7': 'P-256',
        'secp384r1': 'P-384', 'p-384': 'P-384', '1.3.132.0.34': 'P-384',
        'secp521r1': 'P-521', 'p-521': 'P-521', '1.3.132.0.35': 'P-521',
    }.get(value.lower(), value)


@lru_cache(maxsize=256)
def _tls_certificate_values(pem, openssl, timeout):
    # Only cache successful parses, never retry-dependent errors.
    result = run_command(
        [openssl, 'x509', '-noout', '-nameopt', 'RFC2253', '-subject', '-issuer',
         '-sha256', '-fingerprint', '-text'],
        input_text=pem + '\n', timeout=timeout, env=dict(os.environ, LC_ALL='C'))
    if result.returncode:
        raise ValueError('openssl x509 failed')
    body = result.stdout
    subject = pq_match(r'^subject=[ \t]*([^\r\n]*)', body)
    issuer = pq_match(r'^issuer=[ \t]*([^\r\n]*)', body)
    fingerprint = pq_match(r'^sha256 Fingerprint=([0-9a-f:]+)', body).replace(':', '').lower()
    # Only look for a curve in the SubjectPublicKeyInfo, not in extensions.
    spki = body.partition('Subject Public Key Info:')[2].split('X509v3 extensions:', 1)[0]
    public_key = pq_match(r'^\s*Public Key Algorithm:[ \t]*(\S+)', spki)
    curve = pq_match(r'^\s*NIST CURVE:[ \t]*(\S+)', spki) or pq_match(r'^\s*ASN1 OID:[ \t]*(\S+)', spki)
    bits = pq_match(r'^\s*Public-Key:[ \t]*\((\d+) bit', spki)
    signature = pq_match(r'^\s*Signature Algorithm:[ \t]*([^\r\n]+)', body)
    ca = pq_match(r'^[ \t]*X509v3 Basic Constraints:[^\n]*\n[ \t]*CA:(TRUE|FALSE)\b', body)
    error = ''
    if not public_key or len(fingerprint) != 64:
        error = 'certificate fields incomplete'
    elif public_key.lower() == 'id-ecpublickey' and not curve:
        error = 'unknown EC parameters'
    return dict(public_key=public_key, issuer_signature=signature,
                curve=_cert_curve(curve), bits=int(bits) if bits else None,
                subject=subject, issuer=issuer, fingerprint=fingerprint,
                is_ca=ca.upper() == 'TRUE' if ca else None,
                self_issued=bool(subject and subject == issuer), read_error=error)


def inspect_tls_certificates(out, args):
    """Inspect the received list. Self-issued CA names suggest a root, never trust."""
    chain = []
    for index, pem in enumerate(_tls_pems(out)):
        try:
            cert = _tls_certificate_values(pem, args.pqc_openssl, args.pqc_timeout).copy()
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            cert = dict(public_key='', issuer_signature='', curve='', bits=None,
                        subject='', issuer='', fingerprint='', is_ca=None,
                        self_issued=False, read_error=type(exc).__name__)
        role = 'leaf'
        if index:
            role = 'unknown' if cert['read_error'] else 'additional'
            if cert['is_ca']:
                role = 'root' if cert['self_issued'] else 'intermediate'
        cert.update(role=role, source='sent', trust_anchor=False)
        chain.append(cert)
    return chain


@lru_cache(maxsize=4)
def _tls_trust_store(cafile):
    """Local trust only. Never use a server-provided root as a trust anchor."""
    from cryptography import x509
    from cryptography.x509.verification import Store
    if cafile:
        return Store(x509.load_pem_x509_certificates(Path(cafile).expanduser().read_bytes())), 0
    roots = ssl.create_default_context().get_ca_certs(binary_form=True)
    accepted = []
    for der in roots:
        try:
            accepted.append(x509.load_der_x509_certificate(der))
        except ValueError:
            # Some historical roots have encodings rejected by new parsers.
            continue
    return Store(accepted), len(roots) - len(accepted)


def inspect_verified_path(out, args, host):
    """Optional second, independent local validation of the same peer certificate.

    Path building uses cryptography >=42, its own verification policy and
    explicit --pqc-ca-file or Python's loaded CA list. This is not a browser
    trust decision and does not override s_client verification.
    """
    import ipaddress
    cafile = getattr(args, 'pqc_ca_file', None)
    report = dict(status='unavailable', chain=[], diagnostic='',
                  trust_source='ca_file' if cafile else 'python_default')
    pems = _tls_pems(out)
    if not pems:
        return dict(report, diagnostic='no peer certificate')
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import Encoding
        from cryptography.x509.verification import PolicyBuilder, VerificationError
    except (ImportError, OSError):
        return dict(report, diagnostic='optional cryptography >= 42 unavailable')
    try:
        store, skipped = _tls_trust_store(cafile)
        report['skipped_anchors'] = skipped
        try:
            name = x509.IPAddress(ipaddress.ip_address(host))
        except ValueError:
            name = x509.DNSName(host.rstrip('.').encode('idna').decode('ascii'))
        certs = [x509.load_pem_x509_certificate(p.encode('ascii')) for p in pems]
        verifier = PolicyBuilder().store(store).build_server_verifier(name)
        path = verifier.verify(certs[0], certs[1:])
        pem_path = ''.join(c.public_bytes(Encoding.PEM).decode('ascii') for c in path)
        parsed = inspect_tls_certificates(pem_path, args)
        if not parsed or len(parsed) != len(path):
            return dict(report, diagnostic='path metadata unavailable')
        for i, item in enumerate(parsed):
            item.update(source='verified', trust_anchor=(i == len(path) - 1),
                        role='leaf' if i == 0 else 'root' if i == len(path) - 1 else 'intermediate')
        return dict(report, status='verified', chain=parsed)
    except VerificationError as exc:
        return dict(report, status='failed', diagnostic=str(exc)[:350])
    except Exception as exc:
        # An optional backend or an unsupported key must not abort the scan.
        return dict(report, diagnostic=(type(exc).__name__ + ': ' + str(exc))[:350])



# Explicit allowlists: a name containing 'pq' is not proof of PQ security.
TLS_PQ_GROUPS = ('X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024',
                 'MLKEM768', 'MLKEM1024', 'MLKEM512')
# Hybrid ML-KEM key exchanges; only probe client-supported names.
SSH_MLKEM_KEX = ('mlkem768x25519-sha256', 'mlkem768nistp256-sha256',
                 'mlkem1024nistp384-sha384')
SSH_SNTRUP_KEX = ('sntrup761x25519-sha512', 'sntrup761x25519-sha512@openssh.com')
SSH_PQ_KEX = SSH_MLKEM_KEX + SSH_SNTRUP_KEX
SSH_PQ_SIGS = ('ssh-mldsa44-ed25519', 'ssh-mldsa44-ed25519-cert',
               'ssh-mldsa44-ed25519@openssh.com', 'ssh-mldsa44-ed25519-cert-v01@openssh.com')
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
    except (OSError, UnicodeError, ValueError) as e:
        return None, '', str(e)


def pq_list(command, timeout):
    rc, out, error = pq_command(command, timeout)
    return set(re.split(r'[:\s,]+', out.lower().strip())) - {''} if rc == 0 else set()


def pq_match(pattern, output):
    match = re.search(pattern, output, re.M | re.I)
    return match.group(1).strip() if match else ''


def pq_is_signature(name):
    return bool(re.search(r'(?i)\b(?:ml[-_]?dsa[-_]?(?:44|65|87)|slh[-_]?dsa)', name))


def pq_is_p256_group(name):
    # A hybrid that includes P-256 and ML-KEM is not plain P-256.
    return (name or '').lower() in ('p-256', 'prime256v1', 'secp256r1', 'nistp256',
                                    'ecdh-sha2-nistp256')


def pq_is_p256_hostkey(name):
    return bool(re.fullmatch(r'(?:(?:webauthn-)?sk-)?ecdsa-sha2-nistp256'
                             r'(?:-cert-v01)?(?:@openssh\.com)?', name or '', re.I))


def pq_tls_group(out):
    group = pq_match(r'^Negotiated TLS1\.3 group:[ \t]*(\S+)', out)
    if not group or group == '<NULL>':
        # OpenSSL also prints "Peer Temp Key: ECDH, prime256v1, 256 bits".
        temp = pq_match(r'^(?:Peer|Server) Temp Key:[ \t]*([^\r\n]+)', out)
        parts = [part.strip() for part in temp.split(',')]
        group = (parts[1] if parts[0].lower() == 'ecdh' and len(parts) >= 2
                 and not re.match(r'^\d+\s+bits?', parts[1]) else parts[0])
    if pq_is_p256_group(group):
        return 'P-256'
    return {'secp384r1': 'P-384', 'secp521r1': 'P-521'}.get(group.lower(), group)


def pq_tls_probe(host, address, port, args, groups=None, sigs=None, tls12=False):
    import ipaddress
    endpoint = f'[{address}]:{port}' if ':' in address else f'{address}:{port}'
    cmd = [args.pqc_openssl, 's_client', '-connect', endpoint, '-showcerts']
    try:
        ipaddress.ip_address(host)
        cmd += ['-verify_ip', host]
    except ValueError:
        cmd += ['-servername', host, '-verify_hostname', host]
    if args.pqc_ca_file:
        cmd += ['-CAfile', args.pqc_ca_file]
    if groups:
        cmd += ['-tls1_2' if tls12 else '-tls1_3', '-groups', ':'.join(groups)]
        if tls12:
            # Exclude static RSA/DHE when trying to demonstrate ECDHE.
            cmd += ['-cipher', 'kECDHE:!aNULL:!eNULL:!PSK']
    if sigs:
        cmd += ['-sigalgs', ':'.join(sigs)]
    rc, out, error = pq_command(cmd, args.pqc_timeout)
    group = pq_tls_group(out)
    protocol = pq_match(r'^[ \t]*Protocol[ \t]*:[ \t]*(\S+)', out) or pq_match(r'^New, (TLSv[^,]+),', out)
    cipher = pq_match(r'^New,\s*TLSv[^,]+,\s*Cipher is (\S+)', out) or pq_match(r'^\s*Cipher\s*:\s*(\S+)', out)
    signature = pq_match(r'^Peer signature type:[ \t]*([^\r\n]+)', out)
    verified = bool(re.search(r'^\s*Verify return code:\s*0\s*\(ok\)', out, re.M))
    # Partial exchanges may show a group and even a successful verify code.
    complete = (rc == 0 and bool(re.search(r'^New,\s*TLSv[^,]+,\s*Cipher is \S+', out, re.M))
                and bool(cipher and cipher not in ('0000', '(NONE)')))
    chain = inspect_tls_certificates(out, args) if complete else []
    verified_path = inspect_verified_path(out, args, host) if complete and groups is None and sigs is None else {}
    diagnostic = ''
    if not complete or not verified:
        diagnostic = error or ' | '.join(
            line.strip() for line in out.splitlines()
            if re.search(r'error:|alert|no shared|verify error|verify return code:[ \t]*[1-9]|errno=|connect:|unknown option|cannot open|cannot be set|call to .*failed|use -help', line, re.I)
        )[-600:] or f'handshake/verification not confirmed (exit {rc})'
    return dict(complete=complete, group=group, protocol=protocol, cipher=cipher,
                signature=signature, verified=verified and complete, chain=chain,
                verified_path=verified_path, diagnostic=diagnostic, return_code=rc)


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
                       UserKnownHostsFile='"' + kh.replace('%', '%%').replace('"', '\\"') + '"', GlobalKnownHostsFile='/dev/null',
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
    fingerprint = pq_match(r'^debug1: Server host (?:key|certificate): \S+ (SHA256:[A-Za-z0-9+/=]+)', out)
    # Read the peer's initial proposal only. A subsequent rekey can include
    # the local proposal again, which must never be mistaken for a peer offer.
    server = re.search(r'^debug2: peer server KEXINIT proposal\s*$', out, re.M)
    offer = re.split(r'^debug[12]: (?:local client|peer server) KEXINIT proposal', out[server.end():], maxsplit=1, flags=re.M)[0] if server else ''
    offered_kex = list(filter(None, pq_match(r'^debug2: KEX algorithms:[ \t]*([^\r\n]+)', offer).split(',')))
    offered_hostkeys = list(filter(None, pq_match(r'^debug2: host key algorithms:[ \t]*([^\r\n]+)', offer).split(',')))
    diagnostic = '' if complete else (error or ' | '.join(out.strip().splitlines()[-4:])[-600:])
    return dict(complete=complete, group=group, signature=signature,
                verified=bool(args.pqc_known_hosts and complete), offered_kex=offered_kex,
                offered_hostkeys=offered_hostkeys, fingerprint=fingerprint,
                diagnostic=diagnostic, return_code=rc)


def pq_category(protocol, group):
    name = (group or '').lower()
    if protocol == 'TLS' and name in {s.lower() for s in TLS_PQ_GROUPS}:
        return 'ML-KEM'
    if protocol == 'SSH' and name in SSH_MLKEM_KEX:
        return 'ML-KEM'
    if protocol == 'SSH' and name in SSH_SNTRUP_KEX:
        return 'SNTRUP'
    if pq_is_p256_group(name) or name in ('x25519', 'x448', 'p-256', 'p-384', 'p-521', 'dh', 'ecdh', 'rsa', 'secp256r1', 'secp384r1', 'secp521r1') or re.fullmatch(r'(?:curve25519-sha256(?:@libssh\.org)?|curve448-sha512|ecdh-sha2-nistp(?:256|384|521)|diffie-hellman-[a-z0-9-]+|ffdhe[0-9]+|brainpoolp[0-9]+r1(?:tls13)?)', name):
        return 'CLASSICAL'
    return 'UNKNOWN'


def pq_ssh_auth_status(probe):
    if not probe['verified']:
        return 'PQ_SIG_UNVERIFIED'
    # A hybrid host certificate may still rely on a classical CA signature.
    if '-cert' in probe['signature'].lower():
        return 'PQ_SIG_CHAIN_REVIEW'
    return 'PQ_SIG_PINNED'


def pq_is_transport_error(probe):
    if probe['complete']:
        return False
    return probe.get('return_code') is None or bool(re.search(
        r'connection refused|timed out|no route to host|network is unreachable|'
        r'connect:errno=|host key verification failed|remote host identification has changed',
        probe.get('diagnostic', ''), re.I))


def pq_p256_status(default, observations, field, predicate, offers, attempted):
    if default['complete'] and predicate(default.get(field)):
        return 'DEFAULT'
    if any(p['complete'] and predicate(p.get(field)) for p in observations):
        return 'CONFIRMED'
    if any(predicate(name) for name in offers):
        return 'OFFERED'
    if (offers or attempted) and any(p['complete'] for p in observations):
        return 'NOT_PROVEN'
    return 'UNKNOWN'


def pq_scan_endpoint(protocol, host, port, args, capabilities):
    tls = protocol == 'TLS'
    if tls:
        groups = capabilities['tls_groups']
        candidates = [g for g in TLS_PQ_GROUPS if g.lower() in groups]
        signatures = [s for s in TLS_PQ_SIGS if s in capabilities['tls_sigs']]
        classical = [g for g in ('X25519', 'secp256r1', 'secp384r1', 'ffdhe2048') if g.lower() in groups]
    else:
        groups = capabilities['ssh_kex']
        candidates = [g for g in SSH_PQ_KEX if g in groups]
        signatures = [s for s in SSH_PQ_SIGS if s in capabilities['ssh_keys']]
        classical = [g for g in ('curve25519-sha256', 'curve25519-sha256@libssh.org',
                                  'ecdh-sha2-nistp256', 'diffie-hellman-group14-sha256') if g in groups]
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
        return [dict(protocol=protocol, host=host, port=port, address='-', support='UNKNOWN',
                     default='UNKNOWN', authentication='UNKNOWN', fallback='UNKNOWN',
                     pq_candidates=candidates, p256_probes={}, p256_kex='UNKNOWN', p256_hostkey='UNKNOWN',
                     p256_hybrid=False, verified_groups=[], policy_identity_verified=False,
                     pq_identity_verified=False, successful_groups=[], forced_probes={},
                     diagnostic=dns_error, passed=False)]
    results = []
    for address in addresses:
        if args.progress:
            print(f'[PQC {protocol}] {host}:{port} ({address})', file=sys.stderr)

        def probe(kex=None, sigs=None):
            fn = pq_tls_probe if tls else pq_ssh_probe
            return fn(host, address, port, args, kex, sigs)

        default = probe()
        retry = not pq_is_transport_error(default)
        offers = default.get('offered_kex', [])
        offered_keys = default.get('offered_hostkeys', [])
        # Restrict further SSH requests to algorithms both peers actually list.
        # A server offer alone is never credited as a successful handshake.
        forced = {}
        if retry:
            for group in candidates:
                if offers and group not in offers:
                    continue
                if not tls and default['complete'] and group == default['group']:
                    continue
                forced[group] = probe([group])
        successes, verified = [], []
        def remember(p, expected=None):
            if not p or not p['complete']:
                return
            group = p['group']
            if expected and group.lower() != expected.lower():
                return
            if pq_category(protocol, group) in ('ML-KEM', 'SNTRUP'):
                if group not in successes:
                    successes.append(group)
                if p['verified'] and group not in verified:
                    verified.append(group)

        remember(default)
        for group, p in forced.items():
            remember(p, group)
        p256 = {}
        if retry and tls:
            # Probe both versions separately: enabling the curve in one does
            # not imply anything about the other. Name support is version-specific.
            name = next((g for g in ('secp256r1', 'prime256v1', 'P-256') if g.lower() in groups), 'P-256')
            for key, version in (('tls13', 'TLSv1.3'), ('tls12', 'TLSv1.2')):
                if default['complete'] and default['protocol'] == version and pq_is_p256_group(default['group']):
                    continue
                p256[key] = pq_tls_probe(host, address, port, args, [name], tls12=(key == 'tls12'))
        elif retry:
            if 'ecdh-sha2-nistp256' in groups and (not offers or 'ecdh-sha2-nistp256' in offers):
                if not (default['complete'] and pq_is_p256_group(default['group'])):
                    p256['ssh_kex'] = probe(['ecdh-sha2-nistp256'])
            hostkeys = sorted(s for s in capabilities['ssh_keys'] if pq_is_p256_hostkey(s)
                              and (not offered_keys or s in offered_keys))
            if hostkeys and not any(p['complete'] and pq_is_p256_hostkey(p['signature'])
                                    for p in [default, *forced.values(), *p256.values()]):
                p256['ssh_hostkey'] = probe(None, hostkeys)
                remember(p256['ssh_hostkey'])
        def is_classical(p):
            return p and p['complete'] and pq_category(protocol, p['group']) == 'CLASSICAL'
        fallback_probe = None
        choices = [g for g in classical if not offers or g in offers]
        witnessed = any(is_classical(p) for p in [default, *p256.values()])
        if retry and choices and not witnessed:
            fallback_probe = probe(choices)
        fallback = ('YES' if witnessed or is_classical(fallback_probe) else
                    'NOT_PROVEN' if fallback_probe or offers else 'UNKNOWN')
        # Test PQ signature and PQ exchange in one handshake. Do not conflate
        # two separate successes, or a certificate signature and the peer key.
        pq_auth = None
        auth_choices = [s for s in signatures if not offered_keys or s in offered_keys]
        if successes and auth_choices:
            selected = next((g for g in successes if pq_category(protocol, g) == 'ML-KEM'), successes[0])
            pq_auth = probe([selected], auth_choices)
            remember(pq_auth, selected)
        authentication = 'UNKNOWN'
        if (pq_auth and pq_auth['complete'] and pq_auth['group'].lower() == selected.lower()
                and pq_is_signature(pq_auth['signature'])):
            if tls:
                chain = pq_auth['chain']
                authentication = 'PQ_SIG_CHAIN_REVIEW' if pq_auth['verified'] and chain and all(
                    pq_is_signature(c['public_key']) and pq_is_signature(c['issuer_signature'])
                    for c in chain) else 'PQ_SIG_CHAIN_NOT_PROVEN'
            else:
                authentication = pq_ssh_auth_status(pq_auth)
        elif default['complete'] and default['signature']:
            if pq_is_signature(default['signature']):
                authentication = 'PQ_SIG_CHAIN_REVIEW' if tls else pq_ssh_auth_status(default)
            elif re.search(r'(?i)rsa|ecdsa|ed25519|ed448|dsa', default['signature']):
                authentication = 'CLASSICAL_OBSERVED'

        observations = [p for p in (default, *forced.values(), *p256.values(), fallback_probe, pq_auth) if p]
        kex_trials = [p for k, p in p256.items() if k != 'ssh_hostkey']
        tested = bool(kex_trials) and all(not pq_is_transport_error(p) and not re.search(
            r'unknown option|cannot be set|call to .*failed|use -help|invalid command|unknown group',
            p.get('diagnostic', ''), re.I) for p in kex_trials)
        kex_status = pq_p256_status(default, observations, 'group', pq_is_p256_group, offers, tested)
        key_status = 'UNKNOWN' if tls else pq_p256_status(
            default, observations, 'signature', pq_is_p256_hostkey, offered_keys, 'ssh_hostkey' in p256)
        nist = any(pq_category(protocol, g) == 'ML-KEM' for g in successes)
        support = ('ML-KEM' if nist else 'SNTRUP' if successes else
                   'NOT_PROVEN' if candidates and default['complete'] else 'UNKNOWN')
        passed = nist if args.pqc_policy == 'nist' else bool(successes)
        identity = any(pq_category(protocol, g) == 'ML-KEM' for g in verified) if args.pqc_policy == 'nist' else bool(verified)
        results.append(dict(protocol=protocol, host=host, port=port, address=address,
                            support=support, default=pq_category(protocol, default['group']) if default['complete'] else 'UNKNOWN',
                            authentication=authentication, fallback=fallback,
                            pq_candidates=candidates, successful_groups=successes, default_probe=default,
                            forced_probes=forced, classical_probe=fallback_probe, pq_auth_probe=pq_auth,
                            p256_probes=p256, p256_kex=kex_status, p256_hostkey=key_status,
                            p256_hybrid=any(g.lower() in ('secp256r1mlkem768', 'mlkem768nistp256-sha256') for g in successes),
                            diagnostic=default['diagnostic'] or ('client has no recognized PQ KEX' if not candidates and not successes else ''),
                            verified_groups=verified, pq_identity_verified=bool(verified),
                            policy_identity_verified=identity, passed=passed))
    return results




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


def report_endpoint(key):
    protocol, host, port = key
    endpoint = f'[{host}]:{port}' if ':' in host else f'{host}:{port}'
    return f'{protocol} {endpoint}'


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


# Evidence, operator guidance and process exit codes are separate on purpose.
# The same assessment feeds terminal, HTML and JSON. No score is a security guarantee.


STATUS_ORDER = ('ACTION', 'UNKNOWN', 'PLAN', 'OK')
STATUS_TONE = dict(zip(STATUS_ORDER, ('bad', 'unknown', 'warn', 'good')))
POLICY_DATE = "2026-12-16"


def plain_text(value):
    """Keep untrusted server output from moving terminal cursors or faking rows."""
    return ' '.join(re.sub(r'[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]', ' ', str(value)).split())


def tool_paths(args):
    # Never change the shell environment or the user's ssh configuration.
    # macOS LibreSSL does not implement the OpenSSL group discovery command.
    if not args.pqc_openssl:
        args.pqc_openssl = 'openssl'
        if sys.platform == 'darwin':
            for prefix in ('/opt/homebrew', '/usr/local'):
                candidate = prefix + '/opt/openssl@3/bin/openssl'
                if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                    args.pqc_openssl = candidate
                    break
    for attr in ('pqc_openssl', 'pqc_ssh'):
        path = os.path.expanduser(getattr(args, attr))
        setattr(args, attr, shutil.which(path) or path)
    for attr in ('pqc_ca_file', 'pqc_known_hosts'):
        if getattr(args, attr):
            setattr(args, attr, os.path.abspath(os.path.expanduser(getattr(args, attr))))


def read_clients(args, tls, ssh):
    caps, labels = {}, []
    def identify(name, path, flag):
        rc, out, err = pq_command([path, flag], args.pqc_timeout)
        version = plain_text(out.strip().splitlines()[0]) if out.strip() else ''
        labels.append(f'{name}  {path}  ·  {version if rc == 0 else 'unavailable'}')
    if tls:
        path = args.pqc_openssl
        identify('TLS', path, 'version')
        caps['tls_groups'] = pq_list([path, 'list', '-tls1_3', '-tls-groups'], args.pqc_timeout)
        caps['tls_sigs'] = pq_list([path, 'list', '-tls-signature-algorithms'], args.pqc_timeout)
        names = [n for n in TLS_PQ_GROUPS if n.lower() in caps['tls_groups']]
        labels.append('TLS · Local PQ groups  ' + (', '.join(names) or 'no supported PQ group found'))
        sigs = [n for n in TLS_PQ_SIGS if n in caps['tls_sigs']]
        labels.append('TLS · PQ signatures  ' + (', '.join(sigs) or 'none detected'))
    if ssh:
        path = args.pqc_ssh
        identify('SSH', path, '-V')
        caps['ssh_kex'] = pq_list([path, '-Q', 'kex'], args.pqc_timeout)
        caps['ssh_keys'] = pq_list([path, '-Q', 'HostKeyAlgorithms'], args.pqc_timeout)
        names = [n for n in SSH_PQ_KEX if n in caps['ssh_kex']]
        labels.append('SSH · Local PQ exchanges  ' + (', '.join(names) or 'no supported PQ exchange found'))
        sigs = [n for n in SSH_PQ_SIGS if n in caps['ssh_keys']]
        labels.append('SSH · PQ host keys  ' + (', '.join(sigs) or 'none detected'))
    return caps, labels


def add_issue(issues, rank, tone, code, title, action, address=''):
    issues.append(dict(rank=rank, tone=tone, code=code, title=plain_text(title),
                       action=plain_text(action), address=address if address != '-' else ''))


def baseline_report(result, args, issues):
    if not result:
        return []
    local, scan = result.local, result.testssl
    def note(*fields):
        add_issue(issues, *fields)
    if not local.dns:
        note(1, 'unknown', 'DNS', 'Name resolution failed', 'Check the DNS record and resolver.')
        return [['Name resolution', 'failed']]
    rows = [['Addresses', ', '.join(local.addresses) or 'unknown']]
    if local.cname != '-':
        rows.append(['Alias', local.cname])
    if not local.tcp:
        note(2, 'unknown', 'TCP', 'Port unreachable', 'Check the listener, firewall, and network path.')
        return rows + [['TCP', f'Port {local.port} unreachable']]
    if local.revocation.status == REVOCATION_REVOKED:
        note(0, 'bad', 'REVOKED', 'Certificate revoked', 'Replace the certificate immediately and investigate the cause.')
    if not local.date_valid and local.not_after != '-':
        note(0, 'bad', 'VALIDITY', 'Certificate outside its validity period', 'Check the clock and validity dates. Replace the certificate if necessary.')
    if not local.verified:
        if any('certificate verification failed' in e for e in local.errors):
            note(1, 'bad', 'CERT', 'Certificate verification failed', 'Check the hostname, certificate chain, and local trust anchors.')
        else:
            note(2, 'unknown', 'BASE_HANDSHAKE', 'Baseline connection failed', 'Check the TLS service and Python client diagnostics.')
    if local.days_left is not None and 0 <= local.days_left < args.warn_days:
        note(4, 'bad', 'EXPIRY', f'Certificate expires in {local.days_left} days', 'Check certificate renewal and deployment.')
    elif local.days_left is not None and args.warn_days <= local.days_left < 2 * args.warn_days:
        note(25, 'warn', 'RENEW_SOON', f'Certificate expires in {local.days_left} days', 'Check the next scheduled renewal.')
    if local.not_after == '-' and local.verified:
        note(8, 'unknown', 'CERT_READ', 'Could not read certificate', 'Check OpenSSL and the certificate output.')
    if args.revocation != 'off' and local.revocation.status not in ('GOOD', 'REVOKED'):
        note(27, 'unknown' if args.revocation == 'hard' else 'warn', 'REVOCATION',
             'Revocation status unknown', 'Check the issuer response and access to the revocation list.')
    rev = {'GOOD': 'No revocation reported', 'OFF': 'Off', 'REVOKED': 'Revoked'}.get(local.revocation.status, 'Unknown')
    rows.extend([['Baseline', 'Passed' if result.passed else 'Failed'],
                 ['Web service', 'Not tested' if local.http_detected is None else 'HTTP detected' if local.http_detected else 'HTTP unconfirmed'],
                 ['Python TLS', f'{local.tls_version}  {local.cipher}'],
                 ['Certificate expires', local.not_after + (f' ({local.days_left} days)' if local.days_left is not None else '')],
                 ['Issuer', local.issuer], ['Revocation', rev]])
    if scan:
        rows.append(['testssl.sh', f'Grade {scan.worst_grade} · worst finding {scan.worst_severity}'])
        if scan.scan_error:
            rows.append(['Diagnostic', plain_text(scan.scan_error)])
            note(10, 'unknown', 'ENGINE', 'Incomplete testssl.sh scan', 'Check the local installation and timeout.')
        elif not grade_meets_minimum(scan.worst_grade, args.min_grade):
            note(7, 'bad', 'GRADE', f'Grade {scan.worst_grade} below {args.min_grade}', 'Review testssl.sh grade deductions.')
        if severity_at_least(scan.worst_severity, args.fail_severity):
            note(3, 'bad', 'FINDING', 'High-severity testssl.sh finding', 'Check the affected TLS setting in the details.')
        elif any(severity_at_least(f.severity, args.detail_severity) for f in scan.security_findings):
            note(30, 'warn', 'FINDING_REVIEW', 'Findings from testssl.sh', 'Address the most severe findings first.')
        if scan.scanner_warnings:
            note(31, 'unknown' if args.fail_on_scan_warning else 'warn', 'ENGINE_WARN',
                 'Some checks incomplete', 'Review testssl.sh warnings.')
        rows.extend(['Note', plain_text(w)] for w in (scan.grade_reasons + scan.grade_warnings)[:args.max_details])
        findings = sorted([f for f in scan.security_findings if severity_at_least(f.severity, args.detail_severity)
                           or severity_at_least(f.severity, args.fail_severity)], key=finding_sort_key)
        for f in (findings + scan.scanner_warnings)[:args.max_details]:
            rows.append([f.severity + ' ' + plain_text(f.identifier), plain_text(f.text + ' ' + f.cve)])
        if len(findings + scan.scanner_warnings) > args.max_details:
            rows.append(['More findings', 'See JSON or increase --max-details'])
    rows.extend(['Diagnostic', plain_text(s)] for s in dict.fromkeys(local.errors))
    if not result.passed and not any(i['tone'] in ('bad', 'unknown') for i in issues):
        note(8, 'unknown', 'BASE', 'Baseline incomplete', 'Review the baseline errors in the details.')
    return rows


def describe_key(cert):
    algo = cert.get('public_key', '')
    if cert.get('curve'):
        return cert['curve']
    if 'rsa' in algo.lower():
        return 'RSA ' + str(cert.get('bits') or '?')
    return algo or 'Unknown key'


def cert_evidence(r, note, fields):
    """Inventory exactly what was observed. Do not infer an issuer curve from a hash."""
    default = r.get('default_probe') or {}
    path = default.get('verified_path') or {}
    verified = path.get('chain', []) if path.get('status') == 'verified' else []
    probes = [default, r.get('classical_probe'), r.get('pq_auth_probe'),
              *r.get('forced_probes', {}).values(), *r.get('p256_probes', {}).values()]
    seen, sent = set(), []
    leaf = ca_sent = ca_path = False
    for p in probes:
        if not p or not p.get('complete'):
            continue
        if (p.get('protocol') == 'TLSv1.3' and not (p.get('chain') or [{}])[0].get('curve')
                and re.fullmatch('ecdsa_secp256r1_sha256', p.get('signature', ''), re.I)):
            leaf = True
        for idx, c in enumerate(p.get('chain') or []):
            role = c.get('role', 'unknown')
            key = (role, c.get('fingerprint') or (c.get('subject'), c.get('curve'), idx))
            if key in seen:
                continue
            seen.add(key)
            sent.append(c)
            if c.get('curve') == 'P-256':
                if idx == 0:
                    leaf = True
                elif c.get('is_ca') is True:
                    ca_sent = True
    for idx, c in enumerate(verified):
        if c.get('curve') == 'P-256':
            if idx == 0:
                leaf = True
            elif c.get('is_ca') is True:
                ca_path = True
    scope = 'locally verified' if verified else 'server-supplied certificates only'
    if default.get('complete'):
        fields.append(['Certificate path', scope + (' · ' + str(path.get('trust_source', '')) if verified else ' · trust anchor unknown')])
    if path.get('diagnostic') and path.get('status') == 'failed':
        fields.append(['Path diagnostic', plain_text(path['diagnostic'])])
    if verified:
        fields.append(['Local path', ' → '.join(describe_key(c) for c in verified)])
    for c in sent:
        role = {'leaf': 'Server', 'intermediate': 'Intermediate', 'root': 'Possible root',
                'additional': 'Additional'}.get(c.get('role'), 'Unknown')
        fields.append([role + ' · sent', describe_key(c) + ' · ' + (c.get('subject') or 'Name unknown')])
    if verified and len(verified) > 1:
        fields.append(['Trust anchor', describe_key(verified[-1]) + ' · ' + verified[-1].get('subject','')])
    if ca_path or ca_sent:
        note(5, 'bad' if ca_path else 'warn', 'P256_CA' if ca_path else 'P256_CA_SENT',
             'P-256 CA key in the verified path' if ca_path else 'P-256 issuer certificate sent by server',
             'Check the chain with your certificate authority. Plan a chain with no P-256 issuer keys.')
    if leaf:
        note(6, 'bad', 'P256_LEAF', 'Server uses a P-256 key',
             'Generate a new server key such as P-384, then reissue and deploy the certificate.')
    incomplete = (not verified or any(not c.get('public_key') or
                  ('ecpublickey' in c.get('public_key', '').lower() and not c.get('curve')) for c in verified))
    if incomplete and default.get('complete'):
        note(28, 'unknown', 'CHAIN_LIMIT', 'Certificate path only partially checked',
             'Check the Python cryptography package and local root certificates.')
    return leaf, ca_path or ca_sent, incomplete


def assess_address(r, args, issues):
    ip = r['address']
    tls = r['protocol'] == 'TLS'
    d = r.get('default_probe') or {}
    done = bool(d.get('complete'))
    default = r['default']
    good = r.get('successful_groups') or []
    group = d.get('group') if done else ''
    sig = d.get('signature') if done else ''
    diag = r.get('diagnostic', '') or d.get('diagnostic', '')
    forced = r.get('forced_probes') or {}
    offer = d.get('offered_kex', [])
    client = r.get('pq_candidates', list(forced))
    def note(*fields):
        add_issue(issues, *fields, address=ip)
    def has_pq(seq):
        return any(pq_category(r['protocol'], g) in ('ML-KEM', 'SNTRUP') for g in seq)
    policy_group = 'X25519MLKEM768' if tls else 'mlkem768x25519-sha256'
    if ip == '-':
        note(1, 'unknown', 'DNS', 'Name resolution failed', 'Check the DNS record and resolver.')
    elif not done:
        if not tls and re.search('host key verification failed|identification has changed', diag, re.I):
            note(0, 'bad', 'SSH_TRUST', 'SSH host key verification failed',
                 'Verify the fingerprint over an independent channel and compare it with known_hosts.')
        elif re.search(r'no such file|permission denied.*openssl|unknown option|unsupported option', diag, re.I):
            note(1, 'unknown', 'TOOL', 'Test client unavailable', 'Check the local client with --check-tools.')
        elif 'connection refused' in diag.lower() or 'errno=111' in diag.lower():
            note(2, 'unknown', 'TCP', 'Port unreachable', 'Check the listener, firewall, and network path.')
        elif 'timeout' in diag.lower() or 'timed out' in diag.lower():
            note(2, 'unknown', 'TIMEOUT', 'Connection timed out', 'Check the network path and retry with a longer --pqc-timeout.')
        else:
            note(2, 'unknown', 'DEFAULT', 'Default handshake failed',
                 'Check the service, port, and algorithms on both ends.')
    elif not d.get('verified'):
        if not tls and not args.pqc_known_hosts:
            note(9, 'unknown', 'SSH_UNPINNED', 'SSH identity unverified',
                 'Retry with --pqc-known-hosts and a trusted known_hosts file.')
        else:
            note(1, 'bad', 'IDENTITY', 'Server identity unverified',
                 'Check the hostname, chain, and root certificates trusted by this client.' if tls else
                 'Verify the host key independently and compare it with known_hosts.')
    if good:
        possible = ('Yes', 'good')
        if not r['passed']:
            note(13, 'warn', 'POLICY', 'PQ confirmed, ML-KEM unconfirmed',
                 'Enable and test ML-KEM. SNTRUP alone does not meet the selected policy.')
        if not r.get('pq_identity_verified') and done and d.get('verified'):
            note(2, 'bad', 'PQ_TRUST', 'Identity unverified on the PQ connection',
                 'Check the certificate or host key for that specific connection.')
        elif r['passed'] and not r.get('policy_identity_verified') and r.get('pq_identity_verified'):
            note(2, 'bad', 'POLICY_TRUST', 'Identity verified only with another algorithm',
                 'Verify identity again using the required algorithm.')
        if default == 'CLASSICAL':
            note(12, 'warn', 'DEFAULT_CLASSIC', 'PQ available, classical by default',
                 'Check group preferences on both ends. Aim for ' + policy_group + '.')
    elif has_pq(offer):
        possible = ('Offered', 'unknown')
        note(11, 'unknown', 'OFFER', 'Server advertises PQ, handshake unconfirmed',
             'Compare the offer with local capabilities using --check-tools, then retry.')
    elif not done:
        possible = ('Unknown', 'unknown')
    elif not client:
        possible = ('Unknown', 'unknown')
        note(8, 'unknown', 'CLIENT', 'Local client cannot test PQ',
             'Use --check-tools and ' + ('--pqc-openssl' if tls else '--pqc-ssh') + ' to select a suitable client.')
    elif not offer and (not forced or any(
            pq_is_transport_error(p) or not re.search(
                r'alert (?:number )?\d+|handshake failure|no matching|no shared|protocol version|unsupported protocol',
                p.get('diagnostic', ''), re.I) for p in forced.values())):
        possible = ('Unknown', 'unknown')
        note(11, 'unknown', 'INCONCLUSIVE', 'Inconclusive PQ test',
             'Check timeouts, connectivity, and local support. Repeat the test.')
    else:
        possible = ('Unproven', 'warn')
        note(14, 'warn', 'NO_PQ', 'No PQ exchange confirmed',
             ('Check TLS 1.3 and the X25519MLKEM768 group on the TLS endpoint.' if tls else
              'Check the OpenSSH version and KexAlgorithms for mlkem768x25519-sha256.'))
    if default in ('ML-KEM', 'SNTRUP'):
        standard = ('PQ', 'good')
    elif default == 'CLASSICAL':
        standard = ('Classical', 'warn')
    else:
        standard = ('Unknown', 'unknown')
        if done:
            note(15, 'unknown', 'DEFAULT_GROUP', 'Unknown key exchange', 'Check the raw test client output.')
    if not done and not tls and re.search('host key verification failed|identification has changed', diag, re.I):
        identity = ('Failed', 'bad')
    elif not done:
        identity = ('Unknown', 'unknown')
    elif d.get('verified'):
        identity = ('Verified', 'good')
    elif not tls and not args.pqc_known_hosts:
        identity = ('Unverified', 'unknown')
    else:
        identity = ('Failed', 'bad')
    fields = [['Identity on default connection', identity[0]],
              ['Default', (d.get('protocol') or r['protocol']) + ' · ' + (group or 'unknown algorithm') if done else 'Connection failed'],
              ['Server signature', sig or 'unknown'],
              ['Confirmed PQ', ', '.join(good) or possible[0]],
              ['PQ with verified identity', ', '.join(r.get('verified_groups', [])) or 'unproven'],
              ['PQ policy', 'met' if r['passed'] else 'unproven'],
              ['Classical connection', 'possible' if r.get('fallback') == 'YES' else 'unproven']]
    if not tls and d.get('fingerprint'):
        fields.append(['SSH fingerprint', d['fingerprint']])
    if done and r.get('authentication') == 'CLASSICAL_OBSERVED':
        fields.append(['Server identity', 'Classical signature observed. PQ protection can only apply to key exchange here.'])
    if r.get('pq_auth_probe') and r['pq_auth_probe'].get('complete') and pq_is_signature(r['pq_auth_probe'].get('signature','')):
        fields.append(['PQ signature test', r['pq_auth_probe']['signature'] + ' · check the trust chain separately'])
    if diag:
        message = report_short_error(diag)
        fields.append(['Diagnostic', {'timeout':'Timeout','connection refused':'Connection refused',
                      'no route to host':'No route to host','network unreachable':'Network unreachable',
                      'host key verification failed':'SSH host key verification failed',
                      'certificate verification error':'Certificate unverified'}.get(message, plain_text(message))])
    if forced:
        counts = {}
        for g,p in forced.items():
            if not p['complete'] or (p.get('group') or '').lower() != g.lower():
                reason = report_short_error(p.get('diagnostic', ''))
                counts[reason] = counts.get(reason, 0) + 1
        fields.append(['Forced PQ tests', f'{len(forced)-sum(counts.values())}/{len(forced)} succeeded' +
                       ''.join(f' · {n}× {reason}' for reason,n in counts.items())])
    kex, key = r.get('p256_kex', 'UNKNOWN'), r.get('p256_hostkey', 'UNKNOWN')
    names = {'DEFAULT': 'by default', 'CONFIRMED': 'confirmed in a separate test', 'OFFERED': 'advertised only',
             'NOT_PROVEN': 'unproven', 'UNKNOWN': 'unknown'}
    fields.append(['P-256 · Key exchange', names[kex]])
    parts, severity = [], 'info'
    if tls:
        leaf, issuer, incomplete = cert_evidence(r, note, fields)
        if issuer:
            parts.append('CA')
        if leaf:
            parts.append('Server')
        if kex in ('DEFAULT','CONFIRMED'):
            trials = [d, *r.get('p256_probes', {}).values()]
            versions = list(dict.fromkeys(p.get('protocol') for p in trials if p.get('complete') and
                                          pq_is_p256_group(p.get('group')) and p.get('protocol')))
            if versions:
                fields.append(['P-256 · Confirmed with', ', '.join(versions)])
    else:
        incomplete = key == 'UNKNOWN'
        fields.append(['P-256 · Host key', names[key]])
        if key in ('DEFAULT','CONFIRMED','OFFERED'):
            parts.append('Host' if key != 'OFFERED' else 'Host offer')
            note(6 if key != 'OFFERED' else 17, 'bad' if key != 'OFFERED' else 'warn', 'P256_HOST',
                 'P-256 host key ' + names[key],
                 'Deploy the new host key alongside the old one. Distribute its fingerprint before retiring the old key.')
    if kex in ('DEFAULT','CONFIRMED','OFFERED'):
        parts.append({'DEFAULT':'Default','CONFIRMED':'Option','OFFERED':'Offered'}[kex])
        note(6 if kex == 'DEFAULT' else 18, 'bad' if kex == 'DEFAULT' else 'warn', 'P256_KEX',
             'Standalone P-256 key exchange ' + names[kex],
             ('TLS groups' if tls else 'KexAlgorithms') +
             ' need review. Test client compatibility before retiring standalone P-256.')
    if r.get('p256_hybrid'):
        fields.append(['P-256 · Hybrid', 'Confirmed with ML-KEM. Standalone P-256 is assessed separately.'])
        if not parts:
            parts.append('Hybrid')
    if parts:
        severity = 'bad' if any(i['tone'] == 'bad' and i['code'].startswith('P256') and i['address'] == ip for i in issues) else 'warn'
        if parts == ['Hybrid']:
            severity = 'info'
        p256 = ('+'.join(parts), severity)
    elif kex == 'UNKNOWN' or incomplete:
        p256 = ('Unknown', 'unknown')
    else:
        p256 = ('None seen', 'info')
    if done and (kex == 'UNKNOWN' or (not tls and key == 'UNKNOWN')):
        note(26, 'unknown', 'P256_UNKNOWN', 'Inconclusive P-256 test', 'Check local group support and client diagnostics.')
    fields.append(['P-256 · Result', p256[0]])
    return dict(address=ip, fields=fields, group=group or '–', signature=sig or '–',
                confirmed=good, possible=possible, standard=standard, identity=identity, p256=p256,
                meets_policy=bool(r['passed']), meets_verified_policy=bool(r.get('policy_identity_verified')))


SHORT_ACTION = {
    'REVOKED': 'Replace certificate', 'VALIDITY': 'Check validity', 'EXPIRY': 'Renew certificate',
    'DNS': 'Check DNS', 'TCP': 'Check port', 'TIMEOUT': 'Check network path',
    'SSH_TRUST': 'Verify fingerprint', 'SSH_UNPINNED': 'Use known_hosts',
    'IDENTITY': 'Check trust', 'CERT': 'Check certificate', 'P256_CA': 'Review CA chain',
    'P256_CA_SENT': 'Check chain', 'P256_LEAF': 'Replace server key',
    'P256_HOST': 'Replace host key', 'P256_KEX': 'Phase out P-256',
    'NO_PQ': 'Check PQ support', 'CLIENT': 'Check test client', 'INCONCLUSIVE': 'Retry test',
    'DEFAULT_CLASSIC': 'Check preferences', 'REVOCATION': 'Check revocation', 'POLICY': 'Check ML-KEM',
    'ENGINE': 'Check testssl.sh', 'OFFER': 'Check offer', 'DEFAULT': 'Check connection',
    'TOOL': 'Check local tools', 'MIXED': 'Compare addresses', 'CHAIN_LIMIT': 'Check trust path',
    'FINDING': 'Fix TLS finding', 'GRADE': 'Review TLS grade', 'FINDING_REVIEW': 'Review findings',
}


def issue_verdict(issues):
    top = issues[0] if issues and issues[0]['tone'] != 'info' else None
    state = {'bad':'ACTION','warn':'PLAN','unknown':'UNKNOWN'}[top['tone']] if top else 'OK'
    action = SHORT_ACTION.get(top['code'], top['title']) if top else 'No action needed'
    if top and {'P256_CA','P256_CA_SENT'} & {i['code'] for i in issues} and top['code'] in ('P256_CA', 'P256_LEAF') and any(i['code'] == 'P256_LEAF' for i in issues):
        action = 'Replace key and chain' if any(i['code'] == 'P256_CA' for i in issues) else 'Review key and chain'
    return state, action


def endpoint_rows(services):
    """Project the saved evidence into one row per address without contacting DNS.

    Baseline checks belong to a (host, port) pair. Only probe observations
    belong to individual IPs. The aggregate MIXED warning is service-wide.
    """
    import ipaddress
    rows = []
    for number, service in enumerate(services, 1):
        details = service['details']
        items = [(d['address'], d) for d in details]
        if not items:
            items = [(ip, None) for ip in service.get('resolved_addresses', [])] or [('-', None)]
        for address, detail in items:
            try:
                family = 'IPv' + str(ipaddress.ip_address(address).version)
                scope = 'probe' if detail else 'dns'
            except ValueError:
                family, scope, address = '?', 'unknown', 'Unresolved'
            row = {k: service[k] for k in ('host', 'port', 'protocol', 'service_type',
                                           'grade', 'life', 'status', 'action')}
            row.update(number=number, address=address, address_scope=scope,
                       family_port=family + ':' + str(service['port']))
            for key in ('possible', 'standard', 'identity', 'p256'):
                if detail:
                    row[key], row[key + '_tone'] = detail[key]
                else:
                    row[key], row[key + '_tone'] = service[key], service[key + '_tone']
            if len(details) > 1:
                relevant = [finding for finding in service['issues']
                            if finding['code'] != 'MIXED'
                            and finding['address'] in ('', address)]
                row['status'], row['action'] = issue_verdict(relevant)
            row.update(pq_policy_met=detail['meets_policy'] if detail else None,
                       pq_policy_verified=detail['meets_verified_policy'] if detail else None)
            rows.append(row)
    return rows


def set_service_metadata(service, local, label=None, http_mode='auto', one_address=False):
    """Keep the configured application separate from the transport used to test it."""
    if service['protocol'] == 'SSH':
        kind = 'SSH'
    elif label:
        kind = label
    elif http_mode == 'yes' or (local and local.http_detected):
        kind = 'HTTPS'
    else:
        kind = 'TLS'
    addresses = local.addresses if local else []
    service.update(service_type=kind, resolved_addresses=addresses[:1] if one_address else addresses,
                   name=report_endpoint((kind, service['host'], service['port'])))


def service_report(key, local, records, args):
    issues = []
    baseline = baseline_report(local, args, issues)
    details = [assess_address(r, args, issues) for r in records]
    service = dict(name=report_endpoint(key), protocol=key[0], host=key[1], port=key[2],
                   baseline=baseline, details=details, grade=local.testssl.worst_grade if local and local.testssl else '–',
                   life=(str(local.local.days_left) + 'd') if local and local.local.days_left is not None else '–')
    for field in ('possible', 'standard', 'identity', 'p256'):
        values = [d[field] for d in details]
        if not values:
            value, tone = ('Off', 'muted')
        elif all(v == values[0] for v in values):
            value, tone = values[0]
        else:
            value = 'Partial' if field == 'possible' and any(v[0] == 'Yes' for v in values) else 'Mixed'
            tone = 'bad' if any(v[1] == 'bad' for v in values) else 'warn'
            add_issue(issues, 10, 'warn', 'MIXED', 'Results differ across addresses',
                      'Check IPv4, IPv6, and each backend separately.')
        service[field], service[field + '_tone'] = value, tone
    if not details:
        if local and local.local.verified:
            service.update(identity='Verified', identity_tone='good')
        else:
            service.update(identity='Unknown', identity_tone='unknown')
    # Most important confirmed issues come first, then gaps and planning items.
    unique = {}
    for i in issues:
        unique.setdefault((i['code'], i['address']), i)
    issues = sorted(unique.values(), key=lambda i: (['bad','unknown','warn','info'].index(i['tone']), i['rank']))
    # Never let optional path building hide a confirmed migration need.
    issues.sort(key=lambda i: i['code'] == 'CHAIN_LIMIT')
    state, action = issue_verdict(issues)
    service.update(status=state, action=action, issues=issues,
                   pq_policy_met=all(r['passed'] for r in records) if records else None,
                   pq_policy_verified=all(r.get('policy_identity_verified') for r in records) if records else None)
    label = getattr(args, 'service_types', {}).get(key) if getattr(args, 'services', None) else None
    label = label or next((r['service_type'] for r in records if r.get('service_type')), None)
    set_service_metadata(service, local.local if local else None, label, args.http_mode, args.one_address)
    return service


def build_admin_report(results, pq_results, args, clients):
    local = {('TLS', r.local.host, r.local.port): r for r in results}
    by_service = {}
    for r in pq_results:
        by_service.setdefault((r['protocol'],r['host'],r['port']), []).append(r)
    observed = dict.fromkeys([*local, *by_service])
    ordered = [k for k in getattr(args, 'service_types', {}) if k in observed]
    keys = list(dict.fromkeys([*ordered, *observed]))
    services = [service_report(k, local.get(k), by_service.get(k, []), args) for k in keys]
    if args.sort == 'attention':
        services.sort(key=lambda s: STATUS_ORDER.index(s['status']))
    reasons = []
    if any(not r.passed for r in results):
        reasons.append('baseline failed')
    if args.pqc == 'require' and any(not r['passed'] for r in pq_results):
        reasons.append('PQ policy unconfirmed on one or more addresses')
    if args.strict and any(s['status'] != 'OK' for s in services):
        reasons.append('at least one service requires attention')
    target = 'ML-KEM' if args.pqc_policy == 'nist' else 'ML-KEM or SNTRUP'
    policy = ('PQ policy per tested address · ' + target +
              (' required' if args.pqc == 'require' else ' for information only')) if pq_results else 'Baseline only · PQ and P-256 checks disabled'
    if args.strict:
        policy += ' · strict mode'
    if args.demo:
        policy += ' · simulated exit code'
    notes = [
        'ACTION = address a finding. UNKNOWN = key evidence is missing. PLAN = schedule a review or change. OK covers only the checks performed.',
        'Exit code 1 for ' + ('any status other than OK, including incomplete certificate paths.' if args.strict else
                                  'a failed baseline or unmet requirement. Review additional findings separately.'),
    ]
    if pq_results:
        notes += ['PQ means post-quantum key exchange. Yes requires a successful handshake. Unproven covers only the algorithms tested.',
                  'A verified identity can rely on a classical signature. The PQ test alone cannot establish full quantum resistance.',
                  'P-256 · CA = certificate authority. Server or Host = signing key. Default = normal exchange. Option = separate test. Hybrid = confirmed only in combination.',
                  'None seen covers only the variants tested. Missing evidence does not establish a vulnerability.']
    if pq_results and args.pqc_policy == 'nist':
        notes.append('This policy requires ML-KEM. SNTRUP counts as a post-quantum exchange in SSH but alone cannot meet this policy.')
    if any(k[0] == 'TLS' for k in by_service):
        notes += ['Chrome may build a different path. Its planned March 15, 2027 change covers P-256 CA keys in chains to the Chrome Root Store. Locally trusted private roots are outside that change.']
    if any(k[0] == 'SSH' for k in by_service):
        notes += ['SSH uses -F /dev/null to ignore personal configuration. These checks send no login credentials and may appear in server logs.']
    if any(i['code'] == 'CHAIN_LIMIT' for s in services for i in s['issues']):
        notes.append('Independent path validation requires the optional Python cryptography package (version 42 or later) and appropriate trusted root certificates.')
    if args.one_address:
        notes.append('Only the first resolved address per service was selected for algorithm checks.')
    if not results and pq_results:
        notes.append('Baseline checks for expiration, revocation, and testssl.sh findings are disabled.')
    return dict(version=SCRIPT_VERSION, generated_at=datetime.now(timezone.utc).isoformat(timespec='seconds'),
                endpoints=endpoint_rows(services), tables=detail_tables(services, results, pq_results, args),
                demo=args.demo, policy=policy, policy_date=POLICY_DATE, clients=clients, services=services,
                exit_code=int(bool(reasons)), exit_reasons=reasons, notes=notes, strict=args.strict)


def example_report(args):
    """Synthetic fixtures run through the actual decision logic. No network or clients."""
    def entry(n, name, proto, default, pq, signature, *, leaf='P-384', issuer='P-384'):
        verified = bool(default)
        chain = ([dict(role='leaf', curve=leaf, public_key='id-ecPublicKey', subject='CN='+name, is_ca=False),
                  dict(role='intermediate', curve=issuer, public_key='id-ecPublicKey', subject='CN=Demo Issuer', is_ca=True)]
                 if proto == 'TLS' and default else [])
        path = dict(status='verified', chain=chain + [dict(role='root',curve='P-384',is_ca=True,
                         public_key='id-ecPublicKey',subject='CN=Demo Root')], trust_source='Demo') if chain else {}
        d = dict(complete=verified, verified=verified, group=default, signature=signature, chain=chain, verified_path=path,
                 protocol='TLSv1.3' if proto == 'TLS' else 'SSH', diagnostic='' if default else 'timeout')
        return dict(host=name, port=443 if proto=='TLS' else 22, protocol=proto, address='192.0.2.'+str(n),
                    default=pq_category(proto,default), default_probe=d, diagnostic=d['diagnostic'],
                    passed=bool(pq), verified_groups=pq, pq_identity_verified=bool(pq), policy_identity_verified=bool(pq),
                    successful_groups=pq, support='ML-KEM' if pq else 'NOT_PROVEN' if default else 'UNKNOWN',
                    pq_candidates=['X25519MLKEM768'] if proto=='TLS' else ['mlkem768x25519-sha256'],
                    forced_probes={} if pq or not default else {'X25519MLKEM768':dict(complete=False,return_code=1,diagnostic='alert number 40')},
                    fallback='YES' if default=='X25519' else 'NOT_PROVEN',
                    authentication='CLASSICAL_OBSERVED' if default else 'UNKNOWN',
                    p256_kex='NOT_PROVEN' if default else 'UNKNOWN',p256_hostkey='NOT_PROVEN' if default else 'UNKNOWN')
    hybrid = 'X25519MLKEM768'
    ssh = 'mlkem768x25519-sha256'
    data = [entry(10,'web.example','TLS',hybrid,[hybrid],'ecdsa_secp256r1_sha256',leaf='P-256',issuer='P-256'),
            entry(10,'web.example','TLS','X25519',[hybrid],'ecdsa_secp384r1_sha384'),
            entry(12,'archive.example','TLS','X25519',[],'ecdsa_secp384r1_sha384'),
            entry(10,'web.example','SSH',ssh,[ssh],'ssh-ed25519'),
            entry(14,'vpn.example','SSH','',[],'')]
    data[1].update(port=995, service_type='POP3S')
    data[4]['address'] = '2001:db8::14'
    data[1]['forced_probes'][hybrid] = dict(data[1]['default_probe'],group=hybrid)
    data[3]['default_probe']['fingerprint'] = 'SHA256:ExampleValue'
    data[4]['fallback'] = 'UNKNOWN'
    baseline = []
    for r in data[:3]:
        l = LocalResult(r['host'],r['port'], dns=True,tcp=True,verified=True,date_valid=True,
                        http_detected=True if r['port'] == 443 else None,
                        addresses=[r['address']],issuer='CN=Demo Issuer', tls_version='TLSv1.3',
                        cipher='TLS_AES_256_GCM_SHA384', not_after='2027-02-18',days_left=64,
                        revocation=RevocationResult(status='GOOD'))
        baseline.append(HostResult(l, TestsslResult('rating',grades=['A+'],worst_grade='A+')))
    return baseline, data, ['Synthetic data · no network connections']


# The presentation filter never changes which handshakes are attempted.
TABLE_CATALOG = {
    'actions': ('Next steps', 'Which action takes priority?', ['No.', 'Priority', 'Finding', 'Next step']),
    'pq': ('Key exchange', 'What worked on each address? Default shows the test client’s choice. Verified identity must come from the same PQ connection.', ['No.','IP address','Default','Confirmed PQ','With verified identity','Classical possible']),
    'p256': ('P-256 usage', 'Where did we observe P-256? Hybrid also uses ML-KEM. Key exchange shows standalone P-256 only.', ['No.','IP address','Key exchange','Server or host key','Certificate authority','Hybrid confirmed']),
    'cert': ('Certificate chain', 'Which key belongs to whom? Verified identifies a locally validated path. Sent alone does not establish trust.', ['No.','IP address','Role','Key','Evidence','Certificate name']),
    'identity': ('Server identity', 'Did the client verify the server? The signature identifies the server. Key exchange protects confidentiality.', ['No.','IP address','Server signature','Default identity','PQ signature test']),
    'ssh': ('SSH host keys', 'Which key did the server present? Verify fingerprints independently. A handshake does not prove user access.', ['No.','IP address','Host key','Trust','Fingerprint']),
    'tls': ('Web and TLS', 'How did the baseline checks perform? The grade and remaining certificate lifetime apply to the hostname and port.', ['No.','Python TLS','Grade','Expires','Left','Revocation','Worst finding']),
    'findings': ('Errors and notes', 'What explains the assessment? Full diagnostics are available in the raw data.', ['No.','IP address','Source','Message']),
    'probes': ('Handshake attempts', 'How did each attempt end? A rejection or timeout alone cannot rule out support.', ['No.','IP address','Test','Outcome','Negotiated','Identity']),
}
TABLE_ALIASES = dict(chain='cert', certificates='cert', exchange='pq', aktionen='actions', massnahmen='actions', maßnahmen='actions', kette='cert',
                     zertifikate='cert', identitaet='identity', identität='identity',
                     befunde='findings', hinweise='findings', tests='probes', versuche='probes', alle='all')


def selected_tables(args, parser):
    keys = []
    for block in args.tables:
        for value in block.lower().split(','):
            key = TABLE_ALIASES.get(value.strip(),value.strip())
            if key not in TABLE_CATALOG and key != 'all':
                parser.error(f'Unknown table {key!r}. Use --list-tables to see available names.')
            if key not in keys:
                keys.append(key)
    if keys and args.details == 'none':
        parser.error('--tables and --details none are mutually exclusive')
    args.tables = list(TABLE_CATALOG) if 'all' in keys else keys
    if args.details is None:
        args.details = 'all' if keys else 'errors'


def probe_rows(r):
    yield 'Default', r.get('default_probe')
    for name, probe in r.get('forced_probes',{}).items():
        yield name, probe
    for key, probe in r.get('p256_probes',{}).items():
        yield {'tls13':'P-256 TLS 1.3', 'tls12':'P-256 TLS 1.2', 'ssh_hostkey':'P-256 host key',
               'ssh_kex':'P-256 exchange'}.get(key,key), probe
    yield 'Classical choice', r.get('classical_probe')
    yield 'PQ signature', r.get('pq_auth_probe')


def certificate_rows(r):
    path = (r.get('default_probe') or {}).get('verified_path') or {}
    chain = path.get('chain',[]) if path.get('status') == 'verified' else []
    seen = set()
    for label, certs in [('Verified',chain)] + [('Sent',p.get('chain',[])) for _,p in probe_rows(r) if p and p.get('complete')]:
        for c in certs:
            key = c.get('fingerprint') or (c.get('role'), c.get('subject'), c.get('curve'))
            if key in seen:
                continue
            seen.add(key)
            role = {'leaf':'Server','intermediate':'Intermediate','root':'Root' if label=='Verified' else 'Possible root',
                    'additional':'Additional'}.get(c.get('role'),'Unknown')
            yield [role, describe_key(c), label, c.get('subject') or 'Name unknown']


def detail_tables(services, results, pq_results, args):
    if args.details == 'none':
        return []
    local = {(r.local.host,r.local.port):r for r in results}
    index = {(r['protocol'],r['host'],r['port'],r['address']):r for r in pq_results}
    all_details = args.details == 'all'
    names = args.tables or [k for k in TABLE_CATALOG if all_details or k not in ('identity','probes')]
    data = {k:[] for k in names}
    def append(k, *cells):
        if k in data:
            data[k].append([plain_text(v) for v in cells])
    actions = {}
    for num, service in enumerate(services, 1):
        if not all_details and service['status'] == 'OK':
            continue
        proto, host, port = service['protocol'],service['host'],service['port']
        base = local.get((host,port)) if proto == 'TLS' else None
        for issue in service['issues']:
            tag = {'bad':'X ACTION','unknown':'? UNKNOWN','warn':'! PLAN','info':'i Info'}[issue['tone']]
            title = issue['title']
            if issue['address'] and len(service['details']) > 1:
                title += ' (' + issue['address'] + ')'
            item = (tag,title,issue['action'])
            actions.setdefault(item,[]).append(str(num))
        if base:
            b = dict(service['baseline'])
            append('tls', num, base.local.tls_version, service['grade'],base.local.not_after,
                   service['life'],b.get('Revocation','–'),base.testssl.worst_severity if base.testssl else '–')
            for k,v in service['baseline']:
                if k in ('Diagnostic','Note','More findings') or k.split()[0] in KNOWN_SEVERITIES:
                    append('findings',num,'Host',k,v)
        for d in service['details']:
            ip = d['address']
            r = index[proto,host,port,ip]
            fields = dict(d['fields'])
            default = r.get('default_probe') or {}
            done = default.get('complete')
            append('pq',num,ip,d['group'],fields['Confirmed PQ'], fields['PQ with verified identity'],
                   'Yes' if r.get('fallback') == 'YES' else 'Unproven' if r.get('fallback') == 'NOT_PROVEN' else 'Unknown')
            append('identity',num,ip,d['signature'],d['identity'][0],fields.get('PQ signature test',
                   'Unproven' if r.get('pq_auth_probe') else 'Not tested'))
            if proto == 'SSH':
                append('ssh',num,ip,d['signature'],d['identity'][0],default.get('fingerprint') or '–')
            codes = {i['code'] for i in service['issues'] if i.get('address') == ip}
            if 'cert' in data and proto == 'TLS' and (all_details or 'cert' in args.tables or codes & {'P256_CA','P256_LEAF','P256_CA_SENT','IDENTITY','CHAIN_LIMIT'}):
                certs = list(certificate_rows(r))
                for row in certs or [['–','–','Unknown','No certificate available']]:
                    append('cert',num,ip,*row)
            if all_details or 'p256' in args.tables or d['p256'][0] not in ('None seen','Unknown') or 'P256_UNKNOWN' in codes:
                server = fields.get('P-256 · Host key') or ('Yes' if 'P256_LEAF' in codes else
                         'None seen' if done and default.get('chain') and default['chain'][0].get('public_key') and not default['chain'][0].get('read_error') else 'Unknown')
                ca = ('–' if proto == 'SSH' else 'In local path' if 'P256_CA' in codes else
                      'Sent only' if 'P256_CA_SENT' in codes else 'Unknown' if not done or 'CHAIN_LIMIT' in codes else 'None seen')
                kex = fields['P-256 · Key exchange']
                if fields.get('P-256 · Confirmed with'):
                    kex += ' · ' + fields['P-256 · Confirmed with']
                append('p256',num,ip,kex,server,ca,'Yes' if r.get('p256_hybrid') else '–')
            for k in ('Diagnostic','Path diagnostic','Forced PQ tests'):
                if k in fields and (k != 'Forced PQ tests' or all_details or not r.get('successful_groups')):
                    append('findings',num,ip,k,fields[k])
            if 'probes' in data:
                for label,p in probe_rows(r):
                    if not p:
                        continue
                    ok = p['complete']
                    outcome = 'Connected' if ok else report_short_error(p.get('diagnostic',''))
                    negotiated = p.get('group') or '–'
                    if label in ('PQ signature','P-256 host key'):
                        negotiated += ' · ' + (p.get('signature') or '–')
                    append('probes',num,ip,label,outcome,negotiated if ok else '–',
                           'Verified' if p.get('verified') and ok else 'Unverified' if ok else '–')
    for (tag,title,action),numbers in sorted(actions.items(),key=lambda e: 'X?!i'.index(e[0][0][0])):
        append('actions',', '.join(dict.fromkeys(numbers)),tag,title,action)
    tables = []
    for key,rows in data.items():
        if rows or args.tables:
            title,intro,headers = TABLE_CATALOG[key]
            tables.append(dict(id=key,title=title,intro=intro,headers=headers,rows=rows))
    return tables


def print_security_report(report, results, pq_results, args):
    """Adaptive plain/ANSI tables. Keep widths independent of escape codes."""
    import textwrap
    import itertools
    color = ReportColor(args.color, args.palette)
    width = max(60, min(args.width or shutil.get_terminal_size((150,24)).columns, 210))
    services = report['services']
    endpoints = report['endpoints']
    dns_only = any(e['address_scope'] == 'dns' for e in endpoints)
    def line(value='', tone='plain', indent=''):
        value = plain_text(value)
        print('\n'.join(indent + color(v, tone) for v in textwrap.wrap(value, max(1, width-len(indent)), break_on_hyphens=False)) if value else '')
    def title(label):
        print()
        line(label, 'heading')
    def table(headers, widths, rows, continuation=()):
        if not rows:
            return
        def row(values, widths, heading=False):
            cols, tones = [], []
            for value, n in zip(values, widths):
                val, tone = value if isinstance(value, tuple) else (value, 'heading' if heading else 'plain')
                prefix = color.MARKERS.get(tone, '') if not heading else ''
                txt = (prefix + ' ' if prefix else '') + plain_text(val)
                cols.append(textwrap.wrap(txt, n, break_on_hyphens=False) or [''])
                tones.append(tone)
            for bits in itertools.zip_longest(*cols, fillvalue=''):
                print('  '.join(color(bit.ljust(w) if i != len(bits)-1 else bit, t)
                                for i,(bit,w,t) in enumerate(zip(bits,widths,tones))).rstrip())
        row(headers, widths, True)
        for labels, sizes, _ in continuation:
            row(labels, sizes, True)
        print('─' * width if continuation else '  '.join('─'*w for w in widths))
        for index, values in enumerate(rows):
            if index and continuation:
                print()
            row(values, widths)
            for _, sizes, data_rows in continuation:
                row(data_rows[index], sizes)
    if report['demo']:
        line('SAMPLE DATA · No servers contacted', 'warn')
    line(f"SERVICE CHECK  {report['version']}   |   {report['generated_at']}", 'heading')
    line(f"{len(services)} {'service' if len(services) == 1 else 'services'} · "
         f"{len(endpoints)} {'endpoint' if len(endpoints) == 1 else 'endpoints'}", 'heading')
    line(report['policy'])
    print()
    line('LEGEND', 'heading')
    for key,txt in [('ACTION','Address a finding'), ('PLAN','Schedule a review or change'),
                    ('UNKNOWN','Key evidence is missing'), ('OK','No action needed for these checks')]:
        print('  ' + color.status(key.ljust(7), STATUS_TONE[key]) + '  ' + txt)
    line('No. links each service to its details. Multiple addresses share the same service number.')
    if any(i['code'] == 'MIXED' for s in services for i in s['issues']):
        line('Results vary by address. Check every row with the same service number.', 'warn')
    if any(e['service_type'] not in ('SSH','TLS') for e in endpoints):
        line('Service = configured or detected type. A TLS handshake alone cannot verify application behavior.')
    if dns_only:
        line('DNS only = resolved addresses. With PQ testing off, results apply to the hostname and port.', 'info')
    if pq_results:
        line('PQ support = can a compatible client complete a post-quantum key exchange?')
        line('Yes = handshake confirmed. Offered = advertised only. Unproven = no successful PQ exchange in these tests.')
        line('This policy requires ML-KEM for post-quantum key exchange.' if args.pqc_policy == 'nist' else 'This policy accepts ML-KEM and, for SSH, SNTRUP.')
        line('Default = key exchange chosen by the test client. Identity = did that connection verify the server?')
        line('P-256 = elliptic curve flagged for review. CA = certificate authority. Option = confirmed in a separate test.')
        line('Results apply only to the algorithms tested. A post-quantum key exchange can use a classical server signature.')
        if any(s['protocol']=='SSH' for s in services):
            line('The SSH test ignores personal configuration. Use --pqc-known-hosts to verify server identity.')
    if results:
        line('Grade = testssl.sh rating. Left = days until certificate expiration. Both apply to the hostname and port.')
    print()
    line('ENDPOINT SUMMARY', 'heading')
    totals = [(sum(s['status']==k for s in endpoints),k) for k in STATUS_ORDER]
    gap = '   ' if sum(len(str(n))+len(k)+3 for n,k in totals)+9 <= width else ' '
    print(gap.join(color.status(f'{n} {k}', STATUS_TONE[k]) for n,k in totals))
    # Reserve the whole IP literal before fitting optional columns. Stack
    # related fields under the same endpoint when a single row would wrap it.
    def data(e, key):
        if not key:
            return ''
        if key == 'status':
            return e[key], STATUS_TONE[e[key]]
        if key + '_tone' in e:
            return e[key], e[key + '_tone']
        return e[key]

    def field(key, heading, limit=45):
        size = max((len(str(e[key])) + (2 if key == 'status' or key + '_tone' in e else 0)
                    for e in endpoints), default=0)
        return key, heading, max(len(heading), min(limit, size))

    def span(columns):
        return sum(w + 2 for _, _, w in columns) - 2

    def block(columns):
        return ([h for _, h, _ in columns], [w for _, _, w in columns],
                [[data(e, k) for k, _, _ in columns] for e in endpoints])

    number = field('number', 'No.', 7)
    spacer = ('', '', number[2])
    host = field('host', 'Host')
    address = field('address', 'IP address')
    service = field('service_type', 'Service')
    family = field('family_port', 'Family:Port')
    status = [field('status', 'Status'), field('possible', 'PQ support')]
    rest = ([field('standard', 'Default', 13), field('identity', 'Identity', 12),
             field('p256', 'P-256', 14)] if pq_results else [])
    if results:
        rest.extend([field('grade', 'Grade'), field('life', 'Left', 7)])
    action = field('action', 'Next step', 43)
    primary = [number, host, service, address, family] + status
    spare = width - span(primary) + host[2]
    compact = spare < min(17, host[2])
    extra = []
    if compact:
        primary = [number, host, service] + status
        spare = width - span(primary) + host[2]
        address_width = min(address[2], width - spacer[2] - family[2] - 4)
        extra.append([spacer, ('address', 'IP address', address_width), family])
    primary[1] = ('host', 'Host', min(host[2], spare))
    # Keep Default / Identity / P-256 together. Use a separate continuation
    # table with the address repeated when the overview can stay one line.
    if not compact and span(primary + rest) <= width:
        primary.extend(rest)
        rest = []
    if not rest and not compact and width - span(primary) >= 22:
        primary.append(('action', 'Next step', min(action[2], width - span(primary) - 2)))
        action = None
    if rest or action:
        repeat = [number, address]
        together = repeat + rest
        if not compact and span(together) + 22 <= width:
            together.append(('action', 'Next step', width - span(together) - 2))
        else:
            together = []
            tail = [spacer]
            if rest:
                if span([spacer] + rest) + 22 <= width:
                    tail.extend(rest)
                else:
                    if span([spacer] + rest) > width:
                        tail.extend(rest[3:])
                        rest = rest[:3]
                    extra.append([spacer] + rest)
            extra.append(tail + [('action', 'Next step', width - span(tail) - 2)])
    else:
        together = []
    title('1  OVERVIEW')
    table(*block(primary), continuation=[block(cols) for cols in extra])
    if together:
        print()
        table(*block(together))
    if pq_results:
        n = len(pq_results)
        passed = sum(r['passed'] for r in pq_results)
        confirmed = sum(r.get('policy_identity_verified', False) for r in pq_results)
        line(f'{passed}/{n} address checks met the PQ policy. Of those, {confirmed} verified the server identity.')
    reason = ', '.join(report['exit_reasons']) or 'all required checks passed'
    line(f"Exit code {report['exit_code']} · {reason}.", 'heading')
    if not args.strict:
        line('Only required checks affect the exit code. Use --strict to include every status.')
    if args.details == 'none':
        return
    tables = report.get('tables', [])
    if not tables:
        line('No matching details. Use --details all to show all services.')
    for pos, block in enumerate(tables, 2):
        title(f"{pos}  {block['title'].upper()}  ·  --tables {block['id']}")
        headers, rows = block['headers'], block['rows']
        if not rows:
            line('No rows match this selection.')
            continue
        line(block['intro'])
        # Allocate widths by content. Protect short columns and distribute
        # remaining space among long labels, subjects and recommendations.
        desired = [max(len(label), max(len(row[i]) for row in rows)) for i,label in enumerate(headers)]
        desired[0] = min(desired[0], max(4, width//9))
        budget = width - 2*(len(headers)-1)
        widths = [min(n,8) for n in desired]
        while sum(widths) > budget:
            widths[widths.index(max(widths))] -= 1
        while sum(widths) < budget and widths != desired:
            idx = max(range(len(widths)), key=lambda i: (desired[i] > widths[i], -widths[i]))
            widths[idx] += 1
        colored = []
        for row in rows:
            row = list(row)
            if block['id'] == 'actions':
                row[1] = (row[1][2:], {'X':'bad','!':'warn','?':'unknown','i':'info'}[row[1][0]])
            colored.append(row)
        table(headers, widths, colored)
    title('SCOPE')
    for value in report['clients']:
        if (args.details == 'all' and not args.tables) or not value.startswith(('TLS ·', 'SSH ·')):
            line(value)
    # In compact mode, skip the legend and PQ definitions already shown above.
    full = args.details == 'all' and not args.tables
    first = 2 if full or not pq_results else 6 + int(args.pqc_policy == 'nist')
    ca_finding = any(i['code'].startswith('P256_CA') for s in services for i in s['issues'])
    for note in report['notes'][first:]:
        if full or ca_finding or 'Chrome' not in note:
            line(note)
    if args.raw_details:
        title('RAW DATA')
        for result in (report['original_results'] if 'original_results' in report else map(serialise_result,results)):
            print(json.dumps(result, indent=2, ensure_ascii=True, default=str))
        for item in pq_results:
            print(json.dumps(item, indent=2, ensure_ascii=True))



def write_admin_html(path, report):
    """Render the same assessment as the terminal. No scripts or external assets."""
    from html import escape
    import re

    def h(value):
        # Treat certificate names, DNS, client diagnostics and all report data
        # as text. Drop control and directional override characters.
        return escape(re.sub(r'[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]', ' ', str(value)))

    states = {'ACTION': ('bad', 'Action'), 'UNKNOWN': ('unknown', 'Unknown'),
              'PLAN': ('warn', 'Plan'), 'OK': ('good', 'OK')}
    marks = {'good': '+', 'bad': '×', 'warn': '!', 'unknown': '?', 'info': 'i', 'muted': '–'}

    def marker(tone):
        tone = tone if tone in marks else 'muted'
        return f'<b class="mark {tone}">{marks[tone]}</b>'

    def label(tone, title):
        return f'<span class="label">{marker(tone)}<span>{h(title)}</span></span>'

    def verdict(status):
        tone, title = states.get(status, states['UNKNOWN'])
        return f'<strong class="verdict">{label(tone, title)}</strong>'

    css = """
*{box-sizing:border-box}
:root{--ink:#10213a;--muted:#42556f;--line:#cdd8e6;--paper:#fff;--pale:#f1f5fb;--link:#004ebd}
body{margin:0;color:var(--ink);background:var(--pale);font:15px/1.48 system-ui,-apple-system,sans-serif}
main,header>div,footer{width:min(97%,1750px);margin:auto;padding:0 18px}
header{color:white;background:#0e213d;padding:24px 0 26px;border-top:5px solid #38a8ff}
.meta,.sectionhead,summary,.statusbar{display:flex;align-items:center;flex-wrap:wrap;gap:.7rem 1.5rem}
.meta,.sectionhead{justify-content:space-between}
.meta{font:14px/1.5 ui-monospace,monospace;color:#cfe8ff}
.demo{display:inline-block;background:#ffff66;color:#172234;font-weight:800;padding:3px 9px;border-radius:4px}
h1,h2,h3,p,dl,dd{margin:0}
h1{font-size:clamp(25px,3vw,38px);line-height:1.15;letter-spacing:-.025em;margin:16px 0 9px}
h2{font-size:21px;letter-spacing:-.015em}
h3{font-size:16px;margin:18px 0 6px}
a{color:var(--link);text-decoration-thickness:1px;text-underline-offset:3px}
a:hover{color:var(--ink)}
a:focus-visible,summary:focus-visible{outline:3px solid #0872eb;outline-offset:2px}
code,.clients{font:14px/1.45 ui-monospace,'SFMono-Regular',Consolas,monospace}
a,code,dd,.clients,li,td,th,summary,p{overflow-wrap:anywhere}
section{margin:26px 0;scroll-margin-top:12px}
.sectionhead{margin-bottom:12px}
.sectionhead span,footer,.small{color:var(--muted);font-size:14px}
.statusbar{margin-top:20px}
.label{display:inline-flex;align-items:baseline;gap:6px}
.mark{display:inline-grid;place-items:center;font:bold 15px/1 ui-monospace,monospace;width:20px;height:20px;border-radius:4px;color:#0a1424;flex:none}
.good{background:#00e676}.warn{background:#ffff66}.bad{background:#ff4755}
.unknown,.info{background:#38a8ff}.muted{background:#dbe4ef}
.legend,.panel,table{border:1px solid var(--line);background:white;border-radius:9px}
.legend{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;margin-bottom:14px;padding:15px 18px}
.legend{margin-top:12px}.small{font-weight:400}.legend dt{font-weight:700;margin:0 0 3px}
.legend dd{color:var(--muted)}
.legend dd{font-size:14px}
table{width:100%;border-spacing:0;table-layout:fixed;overflow:hidden;font-size:14px}
th,td{text-align:left;vertical-align:top;padding:13px 10px}
thead th{background:#dfe9f6;font-size:13px;vertical-align:bottom}
.overview thead th:first-child{width:3.5%}
.overview thead th:nth-child(2){width:15%}
.overview thead th:nth-child(3){width:6%}
.overview thead th:nth-child(4){width:13%}
.overview thead th:nth-child(5){width:8%}
.overview thead th:nth-child(9){width:9%}
.overview thead th:last-child{width:14%}
.overview th,.overview td{padding:12px 6px}
.overview code{font-size:13px}
.number{font:600 13px/1.4 ui-monospace,monospace;color:var(--muted)}
.overview .small{font-size:13px;margin-top:3px}
nav{display:flex;gap:7px;flex-wrap:wrap;margin:0 0 16px}
nav a{display:inline-block;padding:6px 12px;border-radius:20px;border:1px solid #9abce5;background:#fff;font-size:14px;text-decoration:none;font-weight:600}
nav a:hover{background:#dfefff}
.matrix thead th:first-child{width:4.5rem}
.matrix td{white-space:pre-line}
.matrix tr:nth-child(even):not(:target):not(:hover){background:#f7fafe}
.matrix tr:target th{box-shadow:inset 4px 0 #0872eb}
.matrix td,.matrix th{padding:11px 9px}
.intro{color:var(--muted);font-size:14px;margin-bottom:12px}
tbody th,td{border-top:1px solid var(--line)}
tbody tr:hover,tbody tr:target{background:#e6f1ff}
tbody tr{scroll-margin-top:60px}
tbody th a{display:block}
.panel{margin:12px 0}
.panel:target{outline:3px solid #0872eb;scroll-margin-top:14px}
summary{list-style:none;cursor:pointer;font-weight:700;padding:14px 18px;gap:9px 16px}
summary::-webkit-details-marker{display:none}
summary::before{content:'+';color:var(--link);font:700 19px/1 monospace}
details[open]>summary::before{content:'−'}
tbody th code{font-weight:700}
summary .small{margin-left:auto}
.content{padding:0 18px 15px}
.back{display:inline-block;margin-top:15px;font-size:14px}
ul{padding-left:20px;margin:7px 0}
li+li{margin-top:5px}
footer{padding-bottom:24px}
@media screen and (min-width:1301px) and (max-width:1480px){
.overview{font-size:13px}
.overview .mark{width:17px;height:17px;font-size:13px}
.overview th,.overview td{padding:12px 4px}
}
@media screen and (max-width:1300px){
.overview th,.overview td{padding:9px 14px}
.overview tbody th::before{content:"No. ";color:var(--muted)}
.legend{grid-template-columns:repeat(2,minmax(0,1fr))}
.matrix tbody th::before{content:"No. ";color:var(--muted)}
tbody th a{display:inline}
table,tbody,tr,th,td{display:block}
table{background:none;border:0}
thead{position:absolute;clip-path:inset(50%);height:1px;width:1px;overflow:hidden}
tbody{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}
tr{border:1px solid var(--line);border-radius:8px;background:white}
th,td{padding:9px 14px}
tbody th{border:none}
td{display:grid;grid-template-columns:8rem minmax(0,1fr)}
td::before{content:attr(data-heading);font-weight:600;color:var(--muted)}
}
@media screen and (max-width:720px){
main,header>div,footer{width:100%;padding-left:14px;padding-right:14px}
tbody{grid-template-columns:minmax(0,1fr)}
.statusbar{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.legend{gap:12px;padding:12px}
summary{display:grid;grid-template-columns:18px minmax(0,1fr);padding:13px;gap:7px}
summary .small{grid-column:2;margin-left:0}
.content{padding:0 12px 14px}
td{grid-template-columns:7rem minmax(0,1fr)}
}
@media screen and (max-width:460px){.legend{grid-template-columns:minmax(0,1fr)}}
@page{size:A4 landscape;margin:12mm}
@media print{
header{background:white;color:#111;padding:0 0 8px;border:0}
body,.meta,.demo,.sectionhead span{background:white;color:#111;font-size:10pt}
main,header>div,footer{width:100%;padding:0}
h1{font-size:19pt}h2{font-size:14pt}
th,td,thead th,.intro,code,table,.legend dd,.small,.number{font-size:9pt}
th,td,.matrix td,.matrix th,.overview th,.overview td{padding:4px}
.overview,.overview code,.overview .small,.overview th,.overview td,.number{font-size:8pt}
.overview .mark{width:13px;height:13px;font-size:8pt}
.overview .label{gap:3px}
.matrix thead th:first-child{width:2.7rem}
section{margin:12px 0}
a{color:inherit;text-decoration:none}
.mark{border:1px solid #111;print-color-adjust:exact;-webkit-print-color-adjust:exact}
nav,.back,summary::before{display:none}
details::details-content{display:block;content-visibility:visible}
summary,h2,h3,.sectionhead{break-after:avoid}
tr{break-inside:avoid}
.panel,table{overflow:visible}
}
"""
    services = report['services']
    endpoints = report['endpoints']
    dns_only = any(e['address_scope'] == 'dns' for e in endpoints)
    tables = report.get('tables', [])
    # Keep anchors independent of server data and allow multiple addresses per service.
    # The first entry for a service in the selected tables is its overview link.
    by_number = {str(i): i for i in range(1, len(services) + 1)}
    targets = {}
    for j, table in enumerate(tables, 1):
        for k, row in enumerate(table['rows'], 1):
            if row and str(row[0]) in by_number:
                targets.setdefault(by_number[str(row[0])], f'measurement-{j}-{k}')
    stamp = h(report['generated_at']).replace('T', ' ').replace('+00:00', ' UTC')
    demo = bool(report.get('demo'))
    protocols = {s['name'].split(' ', 1)[0] for s in services}
    what = ' and '.join(p for p in ('TLS', 'SSH') if p in protocols)
    title = (what + ' ' if what else '') + 'Service Report'
    heading = ('Sample data · ' if demo else '') + title
    out = ['<!doctype html><html lang="en-US"><head><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width,initial-scale=1">',
           '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
           'style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">',
           f'<title>{heading}</title><style>{css}</style></head><body>',
           '<header><div><div class="meta">',
           f'<span>check_tls_local · {h(report["version"])}</span>',
           '<span class="demo">SAMPLE DATA · No live scan</span>' if demo else '',
           f'<span>{stamp}</span></div><h1>{title}</h1>',
           f'<p>{h(report["policy"])}</p><div class="statusbar"><span>Status by endpoint row</span>']
    for key, (tone, name) in states.items():
        count = sum(s['status'] == key for s in endpoints)
        out.append(f'<strong>{label(tone, str(count) + " " + name)}</strong>')
    n = len(services)
    out += ['</div></div></header><main><section id="overview"><div class="sectionhead">',
            f'<h2>Overview · {n} {"service" if n == 1 else "services"} · '
            f'{len(endpoints)} endpoint {"row" if len(endpoints) == 1 else "rows"}</h2>',
            f'<span>Exit code <code>{h(report["exit_code"])}</code></span></div>',
            '<p class="small">Action = address a finding · Unknown = missing evidence · Plan = schedule a review or change · OK = no action needed within the scope of these checks</p>',
            '<p class="small">Multiple addresses share the same service number. Grade and certificate lifetime apply to the hostname and port.</p>',
            ('<p class="small"><strong>DNS only</strong> · These addresses came from name resolution. '
             'With PQ testing off, results apply to the hostname and port.</p>') if dns_only else '',
            '<dl class="legend">',
            '<div><dt>PQ support</dt><dd>Can a compatible client complete a post-quantum key exchange?</dd></div>',
            '<div><dt>Default</dt><dd>Which key exchange does the test client negotiate without forcing an algorithm?</dd></div>',
            '<div><dt>Identity</dt><dd>Did the test client verify the server’s identity in the default connection?</dd></div>',
            '<div><dt>P-256</dt><dd>Where did the test detect the P-256 curve? Review these uses for replacement.</dd></div>',
            '</dl>']
    if tables:
        out.append('<nav aria-label="Jump to a detail table">')
        for j, table in enumerate(tables, 1):
            out.append(f'<a href="#table-{j}">{h(table["title"])}</a>')
        out.append('</nav>')
    out.append('<table class="overview" aria-label="Results by endpoint"><thead><tr>')
    columns = [('possible', 'PQ support'), ('standard', 'Default'),
               ('identity', 'Identity'), ('p256', 'P-256')]
    headers = ['No.', 'Host', 'Service', 'IP address', 'Family:Port', 'Status'] + [title for _, title in columns] + ['Next step']
    out.extend(f'<th scope="col">{c}</th>' for c in headers)
    out.append('</tr></thead><tbody>')
    first_row = {}
    for index, s in enumerate(endpoints, 1):
        i = int(s['number'])
        row_id = f'endpoint-{index}'
        first_row.setdefault(i, row_id)
        extra = []
        if s.get('grade', '–') not in ('–','-'):
            extra.append('TLS grade ' + h(s['grade']))
        if s.get('life','–') != '–':
            days = h(s['life']).removesuffix('d')
            unit = 'day' if days in ('1', '-1') else 'days'
            extra.append(f'Expired {days[1:]} {unit} ago' if days.startswith('-') else f'{days} {unit} left')
        caption = '<br><span class="small">' + ' · '.join(extra) + '</span>' if extra else ''
        host = f'<code>{h(s["host"])}</code>'
        if i in targets:
            host = f'<a href="#{targets[i]}">{host}</a>'
        out.append(f'<tr id="{row_id}"><th scope="row"><span class="number">{i}</span></th>')
        out.append(f'<td data-heading="Host"><span>{host}{caption}</span></td>')
        out.append(f'<td data-heading="Service">{h(s["service_type"])}</td>')
        scope = '<span class="small"> · DNS only</span>' if s['address_scope'] == 'dns' else ''
        out.append(f'<td data-heading="IP address"><span><code>{h(s["address"])}</code>{scope}</span></td>')
        out.append(f'<td data-heading="Family:Port"><code>{h(s["family_port"])}</code></td>')
        out.append(f'<td data-heading="Status">{verdict(s["status"])}</td>')
        for key, title in columns:
            out.append(f'<td data-heading="{title}">{label(s[key + "_tone"], s[key])}</td>')
        out.append(f'<td data-heading="Next step">{h(s["action"])}</td></tr>')
    out.append('</tbody></table>')
    checks = [d for s in services for d in s['details']]
    if checks:
        count = sum(bool(d.get('meets_policy')) for d in checks)
        identities = sum(bool(d.get('meets_verified_policy')) for d in checks)
        out.append(f'<p style="margin-top:12px"><strong>{count}/{len(checks)}</strong> address checks met the PQ policy. Of those, <strong>{identities}</strong> verified the server identity.</p>')
    if report.get('exit_reasons'):
        out.append('<p>Exit code 1 · ' + ', '.join(h(t) for t in report['exit_reasons']) + '</p>')
    out.append('</section>')
    if tables:
        out.append('<section><h2>Findings and measurements</h2>')
        for j, table in enumerate(tables, 1):
            title, rows = h(table['title']), table['rows']
            count = len(rows)
            out.append(f'<details class="panel" id="table-{j}" open><summary>'
                       f'<span>{title}</span><span class="small">{count} {"row" if count == 1 else "rows"}</span>'
                       '</summary><div class="content">')
            if table.get('intro'):
                out.append(f'<p class="intro">{h(table["intro"])}</p>')
            if rows:
                columns = [h(col) for col in table['headers']]
                out.append(f'<table class="matrix" aria-label="{title}"><thead><tr>')
                out.extend(f'<th scope="col">{col}</th>' for col in columns)
                out.append('</tr></thead><tbody>')
                for k, row in enumerate(rows, 1):
                    number = by_number.get(str(row[0])) if row else None
                    first = h(row[0]) if row else '–'
                    if number in first_row:
                        first = (f'<a href="#{first_row[number]}" title="{h(services[number - 1]["name"])}" '
                                 f'aria-label="Service {number} in the overview">{first}</a>')
                    out.append(f'<tr id="measurement-{j}-{k}"><th scope="row">{first}</th>')
                    for pos, name in enumerate(columns[1:], 1):
                        value = row[pos] if pos < len(row) else '–'
                        cell = '<br>'.join(h(line) for line in str(value).splitlines())
                        out.append(f'<td data-heading="{name}"><span>{cell}</span></td>')
                    out.append('</tr>')
                out.append('</tbody></table>')
            else:
                out.append('<p>No rows match this selection.</p>')
            out.append('<a class="back" href="#overview">↑ Back to overview</a></div></details>')
        out.append('</section>')
    out.append('<section><h2>Scope</h2>')
    for key, cls in [('notes', 'notes'), ('clients', 'clients')]:
        if report.get(key):
            out.append(f'<ul class="{cls}">' + ''.join(f'<li>{h(line)}</li>' for line in report[key]) + '</ul>')
    out.append('</section></main><footer>This report contains configuration details about the systems tested.</footer></body></html>')
    save_private_report(path, '\n'.join(out))


def translate_snapshot(report):
    """Translate saved 2.6.0 UI strings. Leave measurements, verdicts and raw diagnostics intact."""
    labels = {
        'HANDELN': 'ACTION',
        'OFFEN': 'UNKNOWN',
        'PLANEN': 'PLAN',
        'nicht aufrufbar': 'unavailable',
        'TLS · lokal testbar  ': 'TLS · Local PQ groups  ',
        'keine bekannte PQ-Gruppe erkannt': 'no supported PQ group found',
        'TLS · PQ-Signaturen  ': 'TLS · PQ signatures  ',
        'keine erkannt': 'none detected',
        'SSH · lokal testbar  ': 'SSH · Local PQ exchanges  ',
        'kein bekanntes PQ-Verfahren erkannt': 'no supported PQ exchange found',
        'SSH · PQ-Hostschlüssel  ': 'SSH · PQ host keys  ',
        'Name nicht aufgelöst': 'Name resolution failed',
        'DNS-Eintrag und Resolver prüfen.': 'Check the DNS record and resolver.',
        'offen': 'unknown',
        'Port nicht erreichbar': 'Port unreachable',
        'Listener, Firewall und Netzweg prüfen.': 'Check the listener, firewall, and network path.',
        'Zertifikat widerrufen': 'Certificate revoked',
        'Zertifikat sofort ersetzen und Ursache klären.': 'Replace the certificate immediately and investigate the cause.',
        'Zertifikat außerhalb der Gültigkeit': 'Certificate outside its validity period',
        'Uhrzeit und Gültigkeit prüfen, Zertifikat ersetzen.': 'Check the clock and validity dates. Replace the certificate if necessary.',
        'Zertifikatsprüfung fehlgeschlagen': 'Certificate verification failed',
        'Namen, Zertifikatskette und lokale Vertrauensanker prüfen.': 'Check the hostname, certificate chain, and local trust anchors.',
        'Basisverbindung fehlgeschlagen': 'Baseline connection failed',
        'TLS-Dienst und Diagnose des Python-Clients prüfen.': 'Check the TLS service and Python client diagnostics.',
        'Erneuerung und Auslieferung prüfen.': 'Check certificate renewal and deployment.',
        'Nächste automatische Erneuerung prüfen.': 'Check the next scheduled renewal.',
        'Zertifikat nicht ausgelesen': 'Could not read certificate',
        'OpenSSL und Zertifikatsausgabe prüfen.': 'Check OpenSSL and the certificate output.',
        'Widerrufsstatus offen': 'Revocation status unknown',
        'Antwort der Zertifizierungsstelle und Erreichbarkeit der Sperrliste prüfen.': 'Check the issuer response and access to the revocation list.',
        'Kein Widerruf gemeldet': 'No revocation reported',
        'Ausgeschaltet': 'Off',
        'Widerrufen': 'Revoked',
        'Offen': 'Unknown',
        'Widerruf': 'Revocation',
        'Diagnose': 'Diagnostic',
        'testssl.sh unvollständig': 'Incomplete testssl.sh scan',
        'Lokale Installation und Zeitlimit prüfen.': 'Check the local installation and timeout.',
        'Abwertungen von testssl.sh bearbeiten.': 'Review testssl.sh grade deductions.',
        'Schwerer Befund von testssl.sh': 'High-severity testssl.sh finding',
        'Betroffene TLS-Einstellung in den Details prüfen.': 'Check the affected TLS setting in the details.',
        'Hinweise von testssl.sh': 'Findings from testssl.sh',
        'Sicherheitsbefunde nach Schwere priorisieren.': 'Address the most severe findings first.',
        'Einzelne Tests unvollständig': 'Some checks incomplete',
        'Hinweise von testssl.sh prüfen.': 'Review testssl.sh warnings.',
        'Hinweis': 'Note',
        'Weitere Befunde': 'More findings',
        'Siehe JSON oder --max-details erhöhen': 'See JSON or increase --max-details',
        'Basisprüfung unvollständig': 'Baseline incomplete',
        'Fehler der Basisprüfung in den Details nachlesen.': 'Review the baseline errors in the details.',
        'Pfaddiagnose': 'Path diagnostic',
        'P-256 bei einer Zertifizierungsstelle': 'P-256 CA key in the verified path',
        'P-256 im mitgesendeten Ausstellerzertifikat': 'P-256 issuer certificate sent by server',
        'Zertifikatskette prüfen. Für öffentliche Chrome-Pfade ab 15.03.2027 Ersatz ohne P-256 bei Ausstellern einplanen.': 'Check the chain with your certificate authority. Plan a chain with no P-256 issuer keys.',
        'Server nutzt einen P-256-Schlüssel': 'Server uses a P-256 key',
        'Neuen Serverschlüssel erzeugen, etwa P-384, Zertifikat neu ausstellen und ausrollen.': 'Generate a new server key such as P-384, then reissue and deploy the certificate.',
        'Zertifikatspfad nur teilweise beurteilbar': 'Certificate path only partially checked',
        'Für die vollständige lokale Pfadprüfung Python-Paket cryptography und Vertrauensanker prüfen.': 'Check the Python cryptography package and local root certificates.',
        'SSH-Hostschlüssel nicht bestätigt': 'SSH host key verification failed',
        'Fingerabdruck über einen unabhängigen Kanal mit known_hosts vergleichen.': 'Verify the fingerprint over an independent channel and compare it with known_hosts.',
        'Prüfprogramm nicht nutzbar': 'Test client unavailable',
        'Mit --check-tools den lokalen Client prüfen.': 'Check the local client with --check-tools.',
        'Zeitlimit erreicht': 'Connection timed out',
        'Netzweg prüfen und mit längerem --pqc-timeout wiederholen.': 'Check the network path and retry with a longer --pqc-timeout.',
        'Standardverbindung fehlgeschlagen': 'Default handshake failed',
        'Dienst, Port und Verfahren beider Seiten prüfen.': 'Check the service, port, and algorithms on both ends.',
        'SSH-Identität ungeprüft': 'SSH identity unverified',
        'Mit --pqc-known-hosts und einer geprüften known_hosts wiederholen.': 'Retry with --pqc-known-hosts and a trusted known_hosts file.',
        'Serveridentität nicht bestätigt': 'Server identity unverified',
        'Namen, Zertifikatskette und Vertrauensanker des Prüfclients prüfen.': 'Check the hostname, chain, and root certificates trusted by this client.',
        'Hostschlüssel unabhängig prüfen und mit known_hosts vergleichen.': 'Verify the host key independently and compare it with known_hosts.',
        'Ja': 'Yes',
        'PQ belegt, Vorgabe ML-KEM offen': 'PQ confirmed, ML-KEM unconfirmed',
        'ML-KEM zusätzlich ermöglichen und testen. Der alternative Austausch SNTRUP erfüllt die gewählte Vorgabe nicht.': 'Enable and test ML-KEM. SNTRUP alone does not meet the selected policy.',
        'Identität beim PQ-Test unbestätigt': 'Identity unverified on the PQ connection',
        'Zertifikat oder Hostschlüssel genau dieser Verbindung prüfen.': 'Check the certificate or host key for that specific connection.',
        'Identität nur für anderes Verfahren bestätigt': 'Identity verified only with another algorithm',
        'Identität erneut mit dem vorgeschriebenen Verfahren prüfen.': 'Verify identity again using the required algorithm.',
        'PQ möglich, Standard bleibt klassisch': 'PQ available, classical by default',
        'Reihenfolge der Gruppen auf Client und Server prüfen. Ziel ist ': 'Check group preferences on both ends. Aim for ',
        'Angebot': 'Offered',
        'Server nennt PQ, Verbindung unbelegt': 'Server advertises PQ, handshake unconfirmed',
        'Angebot und lokale Fähigkeiten mit --check-tools vergleichen, dann erneut testen.': 'Compare the offer with local capabilities using --check-tools, then retry.',
        'Prüfclient kann PQ nicht testen': 'Local client cannot test PQ',
        'Mit --check-tools und ': 'Use --check-tools and ',
        ' einen geeigneten Client wählen.': ' to select a suitable client.',
        'PQ-Test ohne belastbare Antwort': 'Inconclusive PQ test',
        'Zeitlimit, Verbindungsfehler und lokale Unterstützung prüfen. Test wiederholen.': 'Check timeouts, connectivity, and local support. Repeat the test.',
        'Kein Beleg': 'Unproven',
        'Kein PQ-Austausch nachgewiesen': 'No PQ exchange confirmed',
        'Am TLS-Endpunkt TLS 1.3 und die Gruppe X25519MLKEM768 prüfen.': 'Check TLS 1.3 and the X25519MLKEM768 group on the TLS endpoint.',
        'OpenSSH-Version und KexAlgorithms für mlkem768x25519-sha256 prüfen.': 'Check the OpenSSH version and KexAlgorithms for mlkem768x25519-sha256.',
        'Klassisch': 'Classical',
        'Austausch nicht erkannt': 'Unknown key exchange',
        'Ausgabe des Prüfclients in den Rohdaten prüfen.': 'Check the raw test client output.',
        'Fehler': 'Failed',
        'Geprüft': 'Verified',
        'Ungeprüft': 'Unverified',
        'Standard': 'Default',
        'PQ bestätigt': 'Confirmed PQ',
        'PQ mit Identitätsprüfung': 'PQ with verified identity',
        'nicht belegt': 'unproven',
        'nicht nachgewiesen': 'unproven',
        'PQ-Signatur im Test': 'PQ signature test',
        'Zeitüberschreitung': 'Timeout',
        'Verbindung abgelehnt': 'Connection refused',
        'Kein Netzweg': 'No route to host',
        'Netz nicht erreichbar': 'Network unreachable',
        'Zertifikat nicht bestätigt': 'Certificate unverified',
        'Erzwungene PQ-Tests': 'Forced PQ tests',
        'im Standard': 'by default',
        'im Zusatztest bestätigt': 'confirmed in a separate test',
        'nur angeboten': 'advertised only',
        'P-256 · Austausch': 'P-256 · Key exchange',
        'P-256 · bestätigt mit': 'P-256 · Confirmed with',
        'P-256 · Hostschlüssel': 'P-256 · Host key',
        'Hostangebot': 'Host offer',
        'P-256-Hostschlüssel ': 'P-256 host key ',
        'Neuen Hostschlüssel parallel ausrollen, Fingerabdruck verteilen und erst dann alten Schlüssel entfernen.': 'Deploy the new host key alongside the old one. Distribute its fingerprint before retiring the old key.',
        'P-256 allein beim Austausch ': 'Standalone P-256 key exchange ',
        'TLS-Gruppen': 'TLS groups',
        ' prüfen. Erst alternative Clients testen, dann reines P-256 ablösen.': ' need review. Test client compatibility before retiring standalone P-256.',
        'Kein Fund': 'None seen',
        'P-256-Test offen': 'Inconclusive P-256 test',
        'Lokale Gruppenunterstützung und Prüflog kontrollieren.': 'Check local group support and client diagnostics.',
        'Aus': 'Off',
        'Teilweise': 'Partial',
        'Gemischt': 'Mixed',
        'Adressen liefern unterschiedliche Ergebnisse': 'Results differ across addresses',
        'IPv4, IPv6 und alle Backends getrennt prüfen.': 'Check IPv4, IPv6, and each backend separately.',
        'Basisprüfung nicht bestanden': 'baseline failed',
        'PQ-Vorgabe nicht überall nachgewiesen': 'PQ policy unconfirmed on one or more addresses',
        'mindestens ein Urteil ungleich OK': 'at least one service requires attention',
        'ML-KEM oder SNTRUP': 'ML-KEM or SNTRUP',
        'PQ-Vorgabe je geprüfter Adresse · ': 'PQ policy per tested address · ',
        ' erforderlich': ' required',
        ' nur berichten': ' for information only',
        'Nur Basisprüfung · PQ und P-256 nicht getestet': 'Baseline only · PQ and P-256 checks disabled',
        ' · strenge Auswertung': ' · strict mode',
        ' · Rückgabecode simuliert': ' · simulated exit code',
        'HANDELN = konkreter Befund. OFFEN = wichtige Messung fehlt. PLANEN = Konfiguration prüfen oder umstellen. OK gilt nur für den Prüfumfang.': 'ACTION = address a finding. UNKNOWN = key evidence is missing. PLAN = schedule a review or change. OK covers only the checks performed.',
        'Rückgabecode 1 bei ': 'Exit code 1 for ',
        'jedem offenen oder negativen Urteil und bei unvollständigem Zertifikatspfad.': 'any status other than OK, including incomplete certificate paths.',
        'fehlgeschlagener Basisprüfung oder verfehlter Pflichtvorgabe. Weitere Befunde separat beachten.': 'a failed baseline or unmet requirement. Review additional findings separately.',
        'PQ bezeichnet den Post-Quanten-Schlüsselaustausch. Ja erfordert eine erfolgreiche Verbindung. Kein Beleg gilt für die getesteten Verfahren.': 'PQ means post-quantum key exchange. Yes requires a successful handshake. Unproven covers only the algorithms tested.',
        'Eine bestätigte Identität kann auf einer klassischen Signatur beruhen. Der PQ-Test beweist keine durchgehend quantensichere Verbindung.': 'A verified identity can rely on a classical signature. The PQ test alone cannot establish full quantum resistance.',
        'P-256 · CA = Zertifizierungsstelle, Server bzw. Host = Signaturschlüssel, Standard = im normalen Austausch, Option = im Zusatztest, Hybrid = nur in Kombination bestätigt.': 'P-256 · CA = certificate authority. Server or Host = signing key. Default = normal exchange. Option = separate test. Hybrid = confirmed only in combination.',
        'Kein Fund gilt nur für die geprüften Varianten. Ein offener Test belegt keine Schwachstelle.': 'None seen covers only the variants tested. Missing evidence does not establish a vulnerability.',
        'ML-KEM ist das hier geforderte Post-Quanten-Verfahren. SNTRUP zählt bei SSH als PQ-Nachweis, erfüllt allein aber diese Vorgabe nicht.': 'This policy requires ML-KEM. SNTRUP counts as a post-quantum exchange in SSH but alone cannot meet this policy.',
        'Der lokal ermittelte Zertifikatspfad kann von Chrome abweichen. Die für den 15.03.2027 angekündigte Chrome-Regel betrifft P-256 bei öffentlichen Zertifizierungsstellen. Private Vertrauensanker sind ausgenommen.': 'Chrome may build a different path. Its planned March 15, 2027 change covers P-256 CA keys in chains to the Chrome Root Store. Locally trusted private roots are outside that change.',
        'SSH läuft mit -F /dev/null ohne persönliche Konfiguration. Die Prüfung sendet keine Anmeldedaten und kann im Serverlog erscheinen.': 'SSH uses -F /dev/null to ignore personal configuration. These checks send no login credentials and may appear in server logs.',
        'Die separate Prüfung des Zertifikatspfads benötigt das optionale Python-Paket cryptography ab Version 42 und passende Stammzertifikate.': 'Independent path validation requires the optional Python cryptography package (version 42 or later) and appropriate trusted root certificates.',
        'Bei den Algorithmustests wurde je Ziel nur die erste aufgelöste Adresse geprüft.': 'Only the first resolved address per service was selected for algorithm checks.',
        'Die Basisprüfung mit Ablauf-, Widerrufs- und testssl.sh-Befunden ist ausgeschaltet.': 'Baseline checks for expiration, revocation, and testssl.sh findings are disabled.',
        'Simulierte Befunde · keine Netzwerkverbindung': 'Synthetic data · no network connections',
    }
    fragments = (
        'TLS · lokal testbar  ',
        'keine bekannte PQ-Gruppe erkannt',
        'TLS · PQ-Signaturen  ',
        'keine erkannt',
        'SSH · lokal testbar  ',
        'kein bekanntes PQ-Verfahren erkannt',
        'SSH · PQ-Hostschlüssel  ',
        'Reihenfolge der Gruppen auf Client und Server prüfen. Ziel ist ',
        'Mit --check-tools und ',
        ' einen geeigneten Client wählen.',
        'im Zusatztest bestätigt',
        'nur angeboten',
        'im Standard',
        'P-256-Hostschlüssel ',
        'P-256 allein beim Austausch ',
        'TLS-Gruppen',
        ' prüfen. Erst alternative Clients testen, dann reines P-256 ablösen.',
        'ML-KEM oder SNTRUP',
        'PQ-Vorgabe je geprüfter Adresse · ',
        ' erforderlich',
        ' nur berichten',
        'Nur Basisprüfung · PQ und P-256 nicht getestet',
        ' · strenge Auswertung',
        ' · Rückgabecode simuliert',
        'Rückgabecode 1 bei ',
        'jedem offenen oder negativen Urteil und bei unvollständigem Zertifikatspfad.',
        'fehlgeschlagener Basisprüfung oder verfehlter Pflichtvorgabe. Weitere Befunde separat beachten.',
    )

    def phrase(text):
        if text in labels:
            return labels[text]
        for key in fragments:
            text = text.replace(key, labels[key])
        text = re.sub(r'^Zertifikat läuft in (\d+) Tagen ab$', r'Certificate expires in \1 days', text)
        text = re.sub(r'^Note (\S+) unter (\S+)$', r'Grade \1 below \2', text)
        return text

    def cell(text):
        return '+'.join(labels.get(part, part) for part in text.split('+'))

    report['policy'] = phrase(report['policy'])
    for key in ('exit_reasons', 'notes'):
        report[key] = [phrase(text) for text in report[key]]
    report['clients'] = [phrase(text) if text.startswith(('TLS ·', 'SSH ·', 'Simulierte Befunde'))
                         else text.replace('Basisprüfung · Python ', 'Baseline · Python ', 1)
                         .replace(' · nicht aufrufbar', ' · unavailable') for text in report['clients']]
    for service in report['services']:
        for key in ('status', 'possible', 'standard', 'identity', 'p256'):
            service[key] = cell(service[key])
        for finding in service['issues']:
            for key in ('title', 'action'):
                finding[key] = phrase(finding[key])
        service['action'] = issue_verdict(service['issues'])[1]
        for pair in service['baseline']:
            pair[0] = labels.get(pair[0], pair[0])
            if pair[0] in ('Revocation', 'More findings'):
                pair[1] = labels.get(pair[1], pair[1])
        for detail in service['details']:
            for key in ('possible', 'standard', 'identity', 'p256'):
                detail[key] = [cell(detail[key][0]), detail[key][1]]
            for pair in detail['fields']:
                pair[0] = labels.get(pair[0], pair[0])
                if pair[0] in ('P-256 · Key exchange', 'P-256 · Host key', 'Confirmed PQ',
                               'PQ with verified identity', 'Diagnostic'):
                    pair[1] = labels.get(pair[1], pair[1])
                elif pair[0] == 'PQ signature test':
                    pair[1] = pair[1].replace(' · Vertrauenskette separat bewerten', ' · check the trust chain separately')
                elif pair[0] == 'Forced PQ tests':
                    pair[1] = re.sub(r'^(\d+/\d+) erfolgreich', r'\1 succeeded', pair[1])


def save_private_report(path, value):
    """Never expose a partial report to readers or give a new report public permissions."""
    dest = Path(path).expanduser()
    if dest.exists() and not dest.is_file():
        raise OSError(f'Expected a regular output file · {dest}')
    temp = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=dest.parent, delete=False) as stream:
            temp = Path(stream.name)
            stream.write(value)
        temp.replace(dest)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def show_saved_report(args, parser):
    """Redisplay a 2.6 snapshot. Never execute a saved tool path, contact a host or regrade."""
    from types import SimpleNamespace
    if (args.hostnames or args.file or args.ssh_host or args.ssh or args.ssh_only or args.demo or
            args.json or args.check_tools or args.pqc_only or args.prepare_testssl or args.strict):
        parser.error('use --from-json only with display options and optionally --html')
    try:
        data = json.loads(Path(args.from_json).expanduser().read_text(encoding='utf-8'))
        report = data['admin']
        if report['version'] not in ('2.6.0', SCRIPT_VERSION) or report['exit_code'] not in (0, 1):
            raise ValueError('invalid version or exit code')
        args.pqc_policy = data['pqc']['policy']
        args.strict = report['strict']
        records = data['pqc']['results']
        originals = data['results']
        legacy = report['version'] == '2.6.0'
        if legacy:
            translate_snapshot(report)
        local = []
        for item in originals:
            l = item['local']
            scan = item['testssl']
            local.append(SimpleNamespace(local=SimpleNamespace(host=l['host'],port=l['port'],
                         tls_version=l['tls_version'],not_after=l['not_after'],
                         addresses=l.get('addresses', []), http_detected=l.get('http_detected')),
                         testssl=SimpleNamespace(worst_severity=scan['worst_severity']) if scan else None))
        if legacy:
            lookup = {(r.local.host, r.local.port): r.local for r in local}
            for service in report['services']:
                baseline = lookup.get((service['host'], service['port'])) if service['protocol'] == 'TLS' else None
                set_service_metadata(service, baseline, http_mode=data.get('scanner', {}).get('http_mode', 'auto'))
        if args.sort == 'attention':
            report['services'].sort(key=lambda s: STATUS_ORDER.index(s['status']))
        report['endpoints'] = endpoint_rows(report['services'])
        report['tables'] = detail_tables(report['services'], local, records, args)
        report['policy'] = 'Saved run · ' + report['policy']
        report['original_results'] = originals
        print_security_report(report, local, records, args)
        if args.html:
            write_admin_html(Path(args.html).expanduser(), report)
        return 0 if report['demo'] else int(report['exit_code'])
    except (KeyError, AttributeError, TypeError, IndexError, ValueError, RecursionError) as exc:
        parser.error('Expected a complete JSON report from version 2.6.0 or ' + SCRIPT_VERSION +
                     ' · ' + plain_text(exc)[:140])


def main() -> int:
    parser = build_parser()
    global BASE_OPENSSL
    args = parser.parse_args()
    services = parse_services(args, parser)
    args.service_types = {}
    if args.list_tables:
        print("DETAIL TABLES · Select with --tables pq,p256,cert or --tables all")
        for key, (label, explanation, _) in TABLE_CATALOG.items():
            print(f"  {key:10}  {label} · {explanation}")
        print("Tables appear in the order you specify. Use --details errors to show only services that need attention.")
        return 0
    selected_tables(args, parser)
    if args.width is not None and not 60 <= args.width <= 210:
        parser.error("--width must be between 60 and 210")
    if args.warn_days < 0 or args.max_details < 1:
        parser.error("--warn-days must be at least 0 and --max-details must be at least 1")
    if args.pqc_timeout < 1:
        parser.error("--pqc-timeout must be positive")
    if args.demo and args.check_tools:
        parser.error("use --demo and --check-tools separately")
    if (args.demo or args.check_tools) and (args.hostnames or args.file or args.ssh_host or args.prepare_testssl):
        parser.error("omit targets and updates when using --demo or --check-tools")
    if args.demo and (args.ssh_only or args.pqc == 'off' or args.pqc_only):
        parser.error("--demo uses a fixed example with both TLS and SSH")
    if args.raw_details and args.details == "none":
        parser.error("--raw-details requires --details errors or --details all")
    outputs = [Path(p).expanduser().resolve() for p in (args.html,args.json) if p]
    inputs = [Path(p).expanduser().resolve() for p in (args.pqc_known_hosts,args.pqc_ca_file,args.file,args.from_json,__file__) if p]
    if len(set(outputs)) != len(outputs) or set(inputs).intersection(outputs):
        parser.error("use a separate file for each input and output")
    if args.from_json:
        return show_saved_report(args, parser)
    tool_paths(args)
    BASE_OPENSSL = args.pqc_openssl
    if args.check_tools:
        caps, labels = read_clients(args, True, True)
        print("LOCAL TOOLS · No server connections")
        print("Python", sys.version.split()[0], "·", ssl.OPENSSL_VERSION)
        for label in labels:
            print(plain_text(label))
        try:
            from cryptography.x509.verification import PolicyBuilder
            print("Local certificate path validation is available.")
        except (ImportError, OSError):
            print("The optional cryptography package (version 42 or later) is unavailable. Only certificates sent by the server will be checked for P-256.")
        return 0 if (any(g.lower() in caps['tls_groups'] for g in TLS_PQ_GROUPS)
                     and any(g in caps['ssh_kex'] for g in (SSH_MLKEM_KEX if args.pqc_policy == 'nist' else SSH_PQ_KEX))) else 1
    if args.demo:
        results, pq_results, clients = example_report(args)
        args.service_types = {(r['protocol'], r['host'], r['port']): r.get('service_type', r['protocol'])
                              for r in sorted(pq_results, key=lambda r: r['host'] != pq_results[0]['host'])}
        finish_reports(results, pq_results, args, clients, {}, None, None)
        return 0
    for path in (args.pqc_known_hosts,args.pqc_ca_file):
        if path and not (os.path.isfile(path) and os.access(path, os.R_OK)):
            parser.error(f"cannot read trust file {path}")
    hosts = load_hostnames(args.hostnames, args.file)
    if not 1 <= args.ssh_port <= 65535 or args.pqc_timeout < 1:
        parser.error("invalid SSH port or PQC timeout")
    if args.pqc == "off" and (args.ssh or args.ssh_only or args.ssh_host or args.pqc_only):
        parser.error("SSH/PQC-only options require PQC scanning")
    if args.prepare_testssl and (args.ssh_only or args.pqc_only):
        parser.error("--prepare-testssl cannot be combined with PQC-only modes")
    ssh_hosts = load_hostnames((hosts if args.ssh or args.ssh_only else []) + args.ssh_host, None)
    for host in hosts + ssh_hosts:
        if host.startswith('-') or re.search(r'[\s/\\@?#=%\x00-\x1f]', host) or '://' in host:
            parser.error("enter a hostname or IP address without a URL scheme, username, or port")
        if ':' in host:
            import ipaddress
            try:
                ipaddress.IPv6Address(host)
            except ValueError:
                parser.error("specify the port in --services, --port or --ssh-port")
    if not hosts and not ssh_hosts and not args.prepare_testssl:
        parser.error("provide at least one target")
    # A requested list replaces the implicit TLS target. Each address is
    # checked by the appropriate protocol, with the original service label
    # retained for reporting. Identical targets are processed only once.
    if services:
        for host in hosts:
            for port, label in services.items():
                protocol = 'SSH' if label == 'SSH' else 'TLS'
                args.service_types[protocol, host, port] = label
    else:
        if not args.ssh_only:
            for host in hosts:
                args.service_types['TLS', host, args.port] = 'TLS'
        for host in ssh_hosts:
            args.service_types['SSH', host, args.ssh_port] = 'SSH'
    tls_targets = [(host, port) for proto, host, port in args.service_types if proto == 'TLS']
    baseline_targets = [] if args.pqc_only else tls_targets
    if not baseline_targets and not args.prepare_testssl:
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

    for host, port in baseline_targets:
        label = args.service_types['TLS', host, port]
        http_mode = ('yes' if label == 'HTTPS' else 'no') if services else args.http_mode
        if args.progress:
            print(f"[local] {host}:{port}", file=sys.stderr)
        local = check_local(
            host,
            port,
            timeout=args.timeout,
            do_ping=not args.no_ping,
            skip_http=http_mode == 'no',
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
                    f"[testssl.sh:{args.tls_scan}] {host}:{port}",
                    file=sys.stderr,
                )
            assert testssl_path is not None
            if http_mode == "yes":
                assume_http = True
            elif http_mode == "no":
                assume_http = False
            else:
                assume_http = local.http_detected is True

            if args.progress:
                detected = "HTTP" if assume_http else "generic TLS"
                print(
                    f"[service] {host}:{port}: {detected}",
                    file=sys.stderr,
                )

            scan = run_testssl(
                host,
                port,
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
    capabilities, clients = {}, []
    if args.pqc != "off":
        has_ssh = any(protocol == "SSH" for protocol, _, _ in args.service_types)
        capabilities, clients = read_clients(args, bool(tls_targets), has_ssh)
        for protocol, host, port in args.service_types:
            pq_results.extend(pq_scan_endpoint(protocol, host, port, args, capabilities))
    if baseline_targets:
        clients.insert(0, f'Baseline · Python {sys.version.split()[0]} · {ssl.OPENSSL_VERSION} · {BASE_OPENSSL}')
    return finish_reports(results, pq_results, args, clients, capabilities, testssl_engine, testssl_path)


def finish_reports(results, pq_results, args, clients, capabilities, testssl_engine, testssl_path):
    report = build_admin_report(results, pq_results, args, clients)
    print_security_report(report, results, pq_results, args)
    if args.html:
        write_admin_html(Path(args.html).expanduser(), report)
    if args.json:
        payload = {
            "generated_at": report["generated_at"],
            "admin": report,
            "scanner": {
                "version": SCRIPT_VERSION,
                "demo": args.demo,
                "engine": "example" if args.demo else "testssl.sh" if args.tls_scan != "off" else "local-only",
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
                "http_mode": "by-service" if args.services else args.http_mode,
                "services": list(dict.fromkeys(f"{item['service_type']}:{item['port']}" for item in report['services'])),
                "revocation_policy": args.revocation,
                "revocation_timeout": args.revocation_timeout,
                "revocation_max_download_mib": args.revocation_max_download_mib,
                "ca_revocation_network_access": bool(results) and not args.demo and args.revocation != "off",
                "phone_out": bool(results) and not args.demo and args.revocation != "off",
            },
            "results": [serialise_result(result) for result in results],
            "pqc": {"policy": args.pqc_policy, "mode": args.pqc,
                    "client_capabilities": {k: sorted(v) for k, v in capabilities.items()},
                    "results": pq_results},
        }
        save_private_report(args.json, json.dumps(payload, indent=2, sort_keys=True) + "\n")

    return report["exit_code"]


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BrokenPipeError:
        raise SystemExit(1)
    except (OSError, UnicodeError) as exc:
        print("Input/output error · " + plain_text(exc), file=sys.stderr)
        raise SystemExit(2)
