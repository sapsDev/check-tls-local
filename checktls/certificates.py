"""Read peer certificates and verify revocation information with OpenSSL."""

from __future__ import annotations

import re
import ssl
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

from . import DEFAULT_USER_AGENT
from .model import (
    REVOCATION_GOOD,
    REVOCATION_NOT_PROVIDED,
    REVOCATION_REVOKED,
    REVOCATION_UNAVAILABLE,
    REVOCATION_UNKNOWN,
    RevocationCache,
    RevocationResult,
)
from .revocation_checks import check_crl, check_ocsp
from .runtime import run_command
from .stapling import read_staple


def parse_openssl_time(value: str) -> datetime:
    """OpenSSL uses English month names independent of the current locale."""
    return datetime.fromtimestamp(ssl.cert_time_to_seconds(value), timezone.utc)


def format_date(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d") if value else "-"


def unique_http_uris(values: Iterable[str]) -> list[str]:
    uris: list[str] = []
    seen: set[str] = set()
    for value in values:
        uri = value.strip()
        try:
            target = urllib.parse.urlsplit(uri)
            if not target.hostname or target.username is not None or target.port == 0:
                continue
        except ValueError:
            continue
        if (
            target.scheme not in {"http", "https"}
            or uri in seen
            or re.search(r"[\x00-\x20\x7f]", uri)
        ):
            continue
        seen.add(uri)
        uris.append(uri)
    return uris


def _published(values: list[str], method: str) -> list[str]:
    uris = unique_http_uris(values)
    if values and not uris:
        raise RuntimeError(f"No supported HTTP(S) {method} address in this certificate")
    return uris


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
                raise RuntimeError(f"redirected to unsupported URI scheme {final_scheme!r}")

            content_length = response.headers.get("Content-Length")
            if content_length:
                try:
                    if int(content_length) > max_bytes:
                        raise RuntimeError(
                            f"download is larger than {max_bytes // (1024 * 1024)} MiB"
                        )
                except ValueError:
                    pass

            payload = response.read(max_bytes + 1)
            if len(payload) > max_bytes:
                raise RuntimeError(f"download exceeded {max_bytes // (1024 * 1024)} MiB")
            cache.put(url, payload)
            return payload
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"HTTP {exc.code}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"connection failed: {exc.reason}") from exc
    except TimeoutError as exc:
        raise RuntimeError("download timed out") from exc


@lru_cache(maxsize=16)
def _status_options(executable):
    """Older OpenSSL builds may support -status but lack message capture."""
    try:
        result = run_command([executable, "s_client", "-help"], timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return []
    help_text = result.stdout + result.stderr
    if "-status" not in help_text or "-msgfile" not in help_text:
        return []
    options = ["-status", "-msg"]
    if "-no_rx_cert_comp" in help_text:
        options.append("-no_rx_cert_comp")
    return options


def combine_revocation_results(
    observations: list[RevocationResult],
) -> RevocationResult:
    precedence = (
        REVOCATION_REVOKED,
        REVOCATION_GOOD,
        REVOCATION_UNKNOWN,
        REVOCATION_UNAVAILABLE,
        REVOCATION_NOT_PROVIDED,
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
    all_details = [detail for item in observations for detail in item.details]
    return RevocationResult(
        status=status,
        sources=list(dict.fromkeys(source for item in selected for source in item.sources)),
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


@dataclass(frozen=True)
class CertificateClient:
    """Keep a single OpenSSL executable for each certificate and revocation check."""

    executable: str

    def fetch_pem_certificates(self, host: str, port: int, *, timeout: int) -> list[str]:
        """Return the certificate chain alone for callers that skip revocation."""
        chain, _ = self.fetch_peer(host, host, port, timeout=timeout, status=False)
        return chain

    def fetch_peer(
        self, host: str, address: str, port: int, *, timeout: int, status: bool
    ) -> tuple[list[str], tuple[str, bytes | None, str]]:
        """Return the sent chain and optional OCSP response from one TLS handshake."""
        command = [
            self.executable,
            "s_client",
            "-connect",
            f"[{address}]:{port}" if ":" in address else f"{address}:{port}",
            "-servername",
            host,
            "-showcerts",
        ]
        staple = ("OFF", None, "")
        options = _status_options(self.executable) if status else []
        try:
            if options:
                # s_client output and the trace may contain session material. Never log them.
                with tempfile.TemporaryDirectory(prefix="check-tls-peer-") as directory:
                    trace = Path(directory) / "handshake"
                    result = run_command(
                        [*command, *options, "-msgfile", str(trace)], timeout=timeout
                    )
                    if result.returncode == 0:
                        staple = read_staple(trace, result.stdout)
                    else:
                        staple = (
                            "UNAVAILABLE",
                            None,
                            "OpenSSL did not complete the stapling check",
                        )
                    if "-----BEGIN CERTIFICATE-----" not in result.stdout:
                        result = run_command(command, timeout=timeout)
                        staple = (
                            "UNAVAILABLE",
                            None,
                            "Only a handshake without a status request succeeded",
                        )
            else:
                result = run_command(command, timeout=timeout)
                if status:
                    staple = (
                        "UNAVAILABLE",
                        None,
                        "This OpenSSL client cannot record a stapled response",
                    )
        except FileNotFoundError as exc:
            raise RuntimeError("openssl is not installed") from exc
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("openssl s_client timed out") from exc

        certificates = re.findall(
            r"-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----",
            result.stdout,
        )
        if not certificates:
            raise RuntimeError("OpenSSL received no server certificate")
        return certificates, staple

    def parse_certificate(self, pem: str, *, timeout: int = 5) -> dict[str, Any]:
        command = [
            self.executable,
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
        self,
        pem: str,
        arguments: list[str],
        *,
        timeout: int,
    ) -> subprocess.CompletedProcess[str]:
        try:
            return run_command(
                [self.executable, "x509", "-noout", *arguments],
                timeout=timeout,
                input_text=pem,
            )
        except FileNotFoundError as exc:
            raise RuntimeError("openssl is not installed") from exc
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("openssl x509 timed out") from exc

    def extract_ocsp_uris(self, pem: str, *, timeout: int) -> list[str]:
        # OpenSSL 3.5.10 can suppress -ocsp_uri in combination with -ext.
        # Query it independently, then fall back to the OCSP access method only.
        result = self.openssl_x509(pem, ["-ocsp_uri"], timeout=timeout)
        if result.returncode == 0 and result.stdout.strip():
            return _published(result.stdout.splitlines(), "OCSP")
        aia = self.openssl_x509(pem, ["-ext", "authorityInfoAccess"], timeout=timeout)
        if aia.returncode:
            raise RuntimeError("OpenSSL could not read OCSP access information")
        return _published(re.findall(r"(?mi)^\s*OCSP\s*-\s*URI:([^\s,]+)", aia.stdout), "OCSP")

    def extract_crl_uris(self, pem: str, *, timeout: int) -> list[str]:
        result = self.openssl_x509(pem, ["-ext", "crlDistributionPoints"], timeout=timeout)
        if result.returncode:
            raise RuntimeError("OpenSSL could not read CRL distribution points")
        return _published(re.findall(r"URI:([^\s,]+)", result.stdout), "CRL")

    def extract_ca_issuer_uris(self, pem: str, *, timeout: int) -> list[str]:
        result = self.openssl_x509(
            pem,
            ["-ext", "authorityInfoAccess"],
            timeout=timeout,
        )
        if result.returncode != 0:
            return []
        return unique_http_uris(re.findall(r"CA Issuers\s*-\s*URI:([^\s,]+)", result.stdout))

    def write_x509_certificate(
        self,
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
                    self.executable,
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
        self,
        certificate_path: Path,
        issuer_path: Path,
        *,
        timeout: int,
    ) -> bool:
        try:
            result = run_command(
                [
                    self.executable,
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
        self,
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
            if self.certificate_is_issued_by(leaf_path, candidate, timeout=timeout):
                return candidate, details

        for index, uri in enumerate(
            self.extract_ca_issuer_uris(pem_chain[0], timeout=timeout),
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
                if not self.write_x509_certificate(payload, candidate, timeout=timeout):
                    details.append(f"issuer {uri}: downloaded data is not an X.509 certificate")
                    continue
                if self.certificate_is_issued_by(leaf_path, candidate, timeout=timeout):
                    return candidate, details
                details.append(f"issuer {uri}: certificate does not issue the server certificate")
            except (RuntimeError, OSError, ValueError) as exc:
                details.append(f"issuer {uri}: {exc}")

        return None, details

    def write_crl(self, payload: bytes, output_path: Path, *, timeout: int) -> bool:
        raw_path = output_path.with_suffix(".download")
        raw_path.write_bytes(payload)
        inform_options = (
            [] if payload.lstrip().startswith(b"-----BEGIN X509 CRL-----") else ["-inform", "DER"]
        )
        try:
            result = run_command(
                [
                    self.executable,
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

    def check_revocation(
        self,
        pem_chain: list[str],
        *,
        timeout: int,
        max_download_bytes: int,
        cache: RevocationCache,
        staple: tuple[str, bytes | None, str] = ("UNAVAILABLE", None, "Stapling was not measured"),
        blocked: str = "",
    ) -> RevocationResult:
        """Collect independent methods. No issuer traffic before authenticating the leaf."""
        leaf = pem_chain[0]
        presence, der, note = staple
        checks = {
            "stapling": [
                RevocationResult(
                    status="ABSENT" if presence == "ABSENT" else REVOCATION_UNAVAILABLE,
                    available={"PRESENT": True, "ABSENT": False}.get(presence),
                    details=[note] if note else [],
                )
            ]
        }
        for key, extract in (("ocsp", self.extract_ocsp_uris), ("crl", self.extract_crl_uris)):
            try:
                uris = extract(leaf, timeout=timeout)
            except (RuntimeError, OSError, ValueError) as exc:
                checks[key] = [RevocationResult(status=REVOCATION_UNAVAILABLE, details=[str(exc)])]
            else:
                checks[key] = [
                    RevocationResult(status=REVOCATION_UNAVAILABLE, available=True, uri=uri)
                    for uri in uris
                ] or [RevocationResult(status=REVOCATION_NOT_PROVIDED, available=False)]

        pending = [
            (key, i, item)
            for key, group in checks.items()
            for i, item in enumerate(group)
            if item.available
        ]
        options = dict(timeout=timeout, max_download_bytes=max_download_bytes, cache=cache)
        issuer_details = []
        if blocked:
            for _, _, item in pending:
                item.status = "NOT_CHECKED"
                item.details.append(blocked)
        elif pending:
            with tempfile.TemporaryDirectory(prefix="check-tls-revocation-") as directory:
                folder = Path(directory)
                leaf_path = folder / "leaf.pem"
                leaf_path.write_text(leaf, encoding="ascii")
                try:
                    issuer, issuer_details = self.find_issuer_certificate(
                        pem_chain, leaf_path, folder, **options
                    )
                except (RuntimeError, OSError, ValueError) as exc:
                    issuer, issuer_details = None, [str(exc)]
                for key, i, item in pending:
                    if not issuer:
                        item.details.extend(
                            ["Could not obtain the issuing certificate", *issuer_details]
                        )
                        continue
                    try:
                        if key == "crl":
                            result = check_crl(
                                self,
                                leaf_path,
                                issuer,
                                folder / f"crl-{i}.pem",
                                item.uri,
                                **options,
                            )
                        else:
                            path = None
                            if key == "stapling":
                                if not der:
                                    item.details.append("Missing OCSP response bytes")
                                    continue
                                path = folder / "staple.der"
                                path.write_bytes(der)
                            result = check_ocsp(
                                self.executable,
                                leaf_path,
                                issuer,
                                item.uri or "",
                                timeout=timeout,
                                response_path=path,
                            )
                    except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
                        item.details.append(f"Check failed: {exc}")
                        continue
                    result.available = True
                    result.uri = item.uri
                    checks[key][i] = result

        combined = combine_revocation_results([item for group in checks.values() for item in group])
        combined.checks = checks
        if blocked:
            combined.status = REVOCATION_UNAVAILABLE
        combined.details = list(
            dict.fromkeys([*issuer_details, *combined.details, *([blocked] if blocked else [])])
        )
        return combined
