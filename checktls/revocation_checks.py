"""Verify status for a specific leaf certificate and its authenticated issuer."""

from __future__ import annotations

import re
import ssl
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .model import (
    REVOCATION_GOOD,
    REVOCATION_REVOKED,
    REVOCATION_UNAVAILABLE,
    REVOCATION_UNKNOWN,
    RevocationCache,
    RevocationResult,
)
from .runtime import run_command

_CLOCK_SKEW = 300
_MAX_AGE_WITHOUT_NEXT_UPDATE = timedelta(days=1)


def _field(output: str, name: str) -> str | None:
    match = re.search(rf"(?mi)^[ \t]*{name}[:=][ \t]*([^\r\n]+)$", output)
    return match[1].strip() if match else None


def _utc(value: str | None) -> datetime | None:
    if not value or value == "NONE":
        return None
    return datetime.fromtimestamp(ssl.cert_time_to_seconds(value), timezone.utc)


def _freshness(result: RevocationResult, output: str, *, ocsp: bool) -> str:
    """Record the issuer's validity window. Return a diagnostic if unusable."""
    try:
        start = _utc(_field(output, "This Update" if ocsp else "lastUpdate"))
        end = _utc(_field(output, "Next Update" if ocsp else "nextUpdate"))
    except (ValueError, OverflowError, OSError):
        return "Invalid status timestamps"
    stamp = "%Y-%m-%d %H:%M:%S UTC"
    result.this_update = start.strftime(stamp) if start else None
    result.next_update = end.strftime(stamp) if end else None
    now = datetime.now(timezone.utc)
    skew = timedelta(seconds=_CLOCK_SKEW if ocsp else 0)
    if not start or start > now + skew:
        return "Missing or future thisUpdate"
    if end:
        if end <= start or end < now - skew:
            return "Status expired or invalid nextUpdate"
    elif not ocsp:
        return "CRL has no nextUpdate"
    elif now - start > _MAX_AGE_WITHOUT_NEXT_UPDATE:
        return "OCSP response has no nextUpdate and is older than 24 hours"
    return ""


def _fail(result: RevocationResult, detail: str) -> RevocationResult:
    result.details.append(detail)
    return result


def check_ocsp(
    executable: str,
    leaf_path: Path,
    issuer_path: Path,
    uri: str,
    *,
    timeout: int,
    response_path: Path | None = None,
) -> RevocationResult:
    """Check a responder or a stapled DER reply with OpenSSL's signed CertID check."""
    stapled = response_path is not None
    source = "OCSP Stapling" if stapled else f"OCSP {uri}"
    result = RevocationResult(status=REVOCATION_UNAVAILABLE, sources=[source])
    transport = (
        ["-respin", str(response_path)] if stapled else ["-url", uri, "-timeout", str(timeout)]
    )
    # A staple was created independently of our request. Try the two common
    # CertID hashes without issuing an additional HTTP request.
    for digest in ["-sha1", "-sha256"] if stapled else ["-sha1"]:
        command = [
            executable,
            "ocsp",
            "-issuer",
            str(issuer_path),
            digest,
            "-cert",
            str(leaf_path),
            *transport,
            "-CAfile",
            str(issuer_path),
            "-verify_other",
            str(issuer_path),
            "-partial_chain",
            "-no_nonce",
            "-validity_period",
            str(_CLOCK_SKEW),
        ]
        try:
            run = run_command(command, timeout=timeout + 5)
        except subprocess.TimeoutExpired:
            return _fail(
                result, "OCSP verification timed out" if stapled else "OCSP query timed out"
            )
        except (OSError, ValueError) as exc:
            return _fail(result, f"Cannot run OpenSSL OCSP check: {exc}")

        output = run.stdout + "\n" + run.stderr
        if not re.search(r"(?mi)^Response verify OK[ \t]*$", output):
            error = (run.stderr.strip() or run.stdout.strip()).splitlines()
            detail = error[0][:220] if error else "No signed response"
            return _fail(result, f"OCSP query or verification failed: {detail}")
        if "no status found" not in output.lower():
            break
    else:
        return _fail(result, "OCSP response has no matching certificate ID")

    # OpenSSL may exit 0 and report successful signature verification even
    # when its separate time check failed. -status_age would also reject
    # current multi-day responses, so apply an age limit only without nextUpdate.
    issue = _freshness(result, run.stdout, ocsp=True)
    if issue or "status times invalid" in output.lower():
        return _fail(result, issue or "OpenSSL rejected the OCSP status timestamps")
    match = re.search(
        rf"(?mi)^{re.escape(str(leaf_path))}:[ \t]+(good|revoked|unknown)[ \t]*$",
        run.stdout,
    )
    if run.returncode != 0 or not match:
        return _fail(result, "OpenSSL could not confirm the status of this certificate")
    result.status = match[1].upper()
    if result.status == REVOCATION_UNKNOWN:
        result.details.append("The OCSP responder returned unknown for this certificate")
    if result.status == REVOCATION_REVOKED:
        result.revocation_time = _field(run.stdout, "Revocation Time")
        result.revocation_reason = _field(run.stdout, "Reason")
        result.details.append("The issuer reports the certificate as revoked")
    return result


def check_crl(
    client,
    leaf_path: Path,
    issuer_path: Path,
    crl_path: Path,
    uri: str,
    *,
    timeout: int,
    max_download_bytes: int,
    cache: RevocationCache,
) -> RevocationResult:
    """Let OpenSSL verify the CRL signature, scope, time and leaf serial number."""
    from .certificates import download_url

    result = RevocationResult(status=REVOCATION_UNAVAILABLE, sources=[f"CRL {uri}"])
    try:
        payload = download_url(uri, timeout=timeout, max_bytes=max_download_bytes, cache=cache)
    except (RuntimeError, OSError, ValueError) as exc:
        return _fail(result, f"CRL download failed: {exc}")

    try:
        if not client.write_crl(payload, crl_path, timeout=timeout):
            return _fail(result, "Downloaded data is not a supported DER or PEM CRL")
        dates = run_command(
            [
                client.executable,
                "crl",
                "-in",
                str(crl_path),
                "-noout",
                "-lastupdate",
                "-nextupdate",
            ],
            timeout=timeout,
        )
        if dates.returncode:
            return _fail(result, "Cannot read CRL dates")
        issue = _freshness(result, dates.stdout, ocsp=False)
        if issue:
            return _fail(result, issue)
        run = run_command(
            [
                client.executable,
                "verify",
                "-crl_check",
                "-partial_chain",
                "-trusted",
                str(issuer_path),
                "-CRLfile",
                str(crl_path),
                str(leaf_path),
            ],
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return _fail(result, "CRL verification timed out")
    except (OSError, ValueError) as exc:
        return _fail(result, f"CRL verification failed: {exc}")

    # A bad CRL can yield multiple errors, including error 23. Require
    # revocation at leaf depth to be the only verification error.
    errors = re.findall(
        r"(?mi)^error (\d+) at (\d+) depth lookup: (.+)$", run.stderr + "\n" + run.stdout
    )
    if run.returncode == 0 and not errors:
        result.status = REVOCATION_GOOD
    elif run.returncode == 2 and len(errors) == 1 and errors[0][:2] == ("23", "0"):
        result.status = REVOCATION_REVOKED
        result.details.append("The signed CRL lists the certificate serial number")
    else:
        reason = errors[0][2] if errors else f"OpenSSL exited with status {run.returncode}"
        return _fail(result, f"CRL verification failed: {reason}")
    return result
