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
from .runtime import run_command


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
        scheme = urllib.parse.urlparse(uri).scheme.lower()
        if scheme not in {"http", "https"} or uri in seen:
            continue
        seen.add(uri)
        uris.append(uri)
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


def concise_command_error(result: subprocess.CompletedProcess[str]) -> str:
    lines = [
        line.strip() for line in (result.stderr + "\n" + result.stdout).splitlines() if line.strip()
    ]
    return lines[-1] if lines else f"OpenSSL exited with status {result.returncode}"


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
        command = [
            self.executable,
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
        result = self.openssl_x509(pem, ["-ocsp_uri"], timeout=timeout)
        if result.returncode != 0:
            return []
        return unique_http_uris(result.stdout.splitlines())

    def extract_crl_uris(self, pem: str, *, timeout: int) -> list[str]:
        result = self.openssl_x509(
            pem,
            ["-ext", "crlDistributionPoints"],
            timeout=timeout,
        )
        if result.returncode != 0:
            return []
        return unique_http_uris(re.findall(r"URI:([^\s,]+)", result.stdout))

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
            except RuntimeError as exc:
                details.append(f"issuer {uri}: {exc}")

        return None, details

    def check_ocsp(
        self,
        leaf_path: Path,
        issuer_path: Path,
        uri: str,
        *,
        timeout: int,
    ) -> RevocationResult:
        source = f"OCSP {uri}"
        command = [
            self.executable,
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
                details=[f"OCSP response could not be verified: {concise_command_error(result)}"],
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

    def check_crl(
        self,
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

        if not self.write_crl(payload, crl_path, timeout=timeout):
            return RevocationResult(
                status=REVOCATION_UNAVAILABLE,
                sources=[source],
                details=["downloaded data is not a supported DER/PEM CRL"],
            )

        command = [
            self.executable,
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
                details=["the certificate serial number is present in the CA's signed CRL"],
            )
        if result.returncode == 0:
            return RevocationResult(status=REVOCATION_GOOD, sources=[source])
        return RevocationResult(
            status=REVOCATION_UNAVAILABLE,
            sources=[source],
            details=[f"CRL could not be validated: {concise_command_error(result)}"],
        )

    def check_revocation(
        self,
        pem_chain: list[str],
        *,
        timeout: int,
        max_download_bytes: int,
        cache: RevocationCache,
    ) -> RevocationResult:
        leaf = pem_chain[0]
        crl_uris = self.extract_crl_uris(leaf, timeout=timeout)
        ocsp_uris = self.extract_ocsp_uris(leaf, timeout=timeout)
        if not crl_uris and not ocsp_uris:
            return RevocationResult(
                status=REVOCATION_NOT_PROVIDED,
                details=[
                    "the certificate contains neither a supported HTTP(S) CRL nor an OCSP URI"
                ],
            )

        with tempfile.TemporaryDirectory(prefix="check-tls-revocation-") as directory:
            temp_path = Path(directory)
            leaf_path = temp_path / "leaf.pem"
            leaf_path.write_text(leaf, encoding="ascii")
            issuer_path, issuer_details = self.find_issuer_certificate(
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
                observation = self.check_crl(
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
                combined.details = list(dict.fromkeys([*issuer_details, *combined.details]))
                return combined

            for uri in ocsp_uris:
                observation = self.check_ocsp(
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
            combined.details = list(dict.fromkeys([*issuer_details, *combined.details]))
            return combined
