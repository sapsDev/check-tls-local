"""Check reachability, service identity, expiration and policy at hostname and port level."""

from __future__ import annotations

import argparse
import socket
import ssl
import subprocess
from datetime import datetime, timezone

from .certificates import CertificateClient
from .model import (
    REVOCATION_GOOD,
    REVOCATION_OFF,
    REVOCATION_REVOKED,
    SECURITY_SEVERITY_ORDER,
    HostResult,
    LocalResult,
    RevocationCache,
    TestsslResult,
    grade_meets_minimum,
    severity_at_least,
)
from .revocation import skipped_revocation
from .runtime import ping_check, resolve_addresses, resolve_cname, tcp_check
from .web import probe_web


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
    one_address: bool = False,
    openssl: str = "openssl",
) -> LocalResult:
    client = CertificateClient(openssl)
    result = LocalResult(host=host, port=port)
    if revocation_mode != "off":
        result.revocation = skipped_revocation("No server certificate available")
    result.cname = resolve_cname(host)
    result.ping = ping_check(host) if do_ping else False

    try:
        result.addresses = resolve_addresses(host, port)
        result.dns = bool(result.addresses)
    except (OSError, UnicodeError) as exc:
        result.errors.append(f"DNS resolution failed: {exc}")
        return result

    result.tcp = tcp_check(host, port, timeout=timeout)
    if not result.tcp:
        result.errors.append(f"TCP connection to port {port} failed")
        return result

    peer = host
    trusted_leaf = None
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as raw_socket:
            with context.wrap_socket(raw_socket, server_hostname=host) as tls_socket:
                peer = tls_socket.getpeername()[0]
                trusted_leaf = tls_socket.getpeercert(binary_form=True)
                result.verified = True
                result.tls_version = tls_socket.version() or "-"
                cipher = tls_socket.cipher()
                result.cipher = cipher[0] if cipher else "-"
    except ssl.SSLCertVerificationError as exc:
        result.errors.append(f"certificate verification failed: {exc.verify_message}")
    except (ssl.SSLError, OSError) as exc:
        result.errors.append(f"TLS handshake failed: {exc}")

    try:
        pem_chain, staple = client.fetch_peer(
            host,
            peer,
            port,
            status=revocation_mode != "off",
            timeout=max(10, timeout * 2),
        )
        certificate = client.parse_certificate(pem_chain[0])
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
            not_before_dt and not_after_dt and not_before_dt <= now <= not_after_dt
        )
        if not result.date_valid:
            result.errors.append("certificate is not currently valid")

        if revocation_mode != "off":
            blocked = ""
            if not trusted_leaf:
                blocked = "Server identity not verified. No issuer requests sent."
            elif ssl.PEM_cert_to_DER_cert(pem_chain[0]) != trusted_leaf:
                blocked = (
                    "Python and OpenSSL received different certificates. No issuer requests sent."
                )
            try:
                result.revocation = client.check_revocation(
                    pem_chain,
                    staple=staple,
                    blocked=blocked,
                    timeout=revocation_timeout,
                    max_download_bytes=revocation_max_download_bytes,
                    cache=revocation_cache,
                )
            except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
                result.revocation = skipped_revocation(f"Revocation check unavailable: {exc}")
    except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        result.errors.append(str(exc))

    if not skip_http:
        # Each web socket verifies the requested name and chain independently.
        for address in result.addresses[:1] if one_address else result.addresses:
            result.web[address] = probe_web(host, address, port, timeout)
        result.http_detected = any(
            attempt["http_version"] for attempts in result.web.values() for attempt in attempts
        )

    return result


def evaluate_host(
    local: LocalResult, scan: TestsslResult | None, args: argparse.Namespace
) -> HostResult:
    result = HostResult(local=local, testssl=scan)

    if not local.dns or not local.tcp:
        result.failures.extend(local.errors or ["DNS lookup or TCP connection failed"])
        return result
    if not local.verified:
        result.failures.append("certificate chain or hostname verification failed")
    if not local.date_valid:
        result.failures.append("certificate validity period check failed")
    if local.days_left is not None and local.days_left < args.warn_days:
        result.failures.append(
            f"certificate expires in {local.days_left} days. Threshold is {args.warn_days} days"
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
            f"certificate revocation status is not conclusive (status: {local.revocation.status})"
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
                key=lambda finding: SECURITY_SEVERITY_ORDER.get(finding.severity, -1),
            )
            result.failures.append(f"testssl.sh reports {worst.severity} findings")

        if args.fail_on_scan_warning and scan.scanner_warnings:
            result.failures.append("testssl.sh reports incomplete or unreliable checks")

    return result
