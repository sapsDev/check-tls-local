"""Inspect the supplied TLS chain and optionally build a local trust path."""

from __future__ import annotations

import os
import re
import ssl
import subprocess
from functools import lru_cache
from pathlib import Path

from .runtime import first_match, run_command

# Public keys describe the certificate holders. The issuer's signature on a
# certificate is a separate object and does not identify a holder's curve.


def _tls_pems(out):
    # Restrict s_client output to its -showcerts section, excluding application
    # data and the duplicate "Server certificate" description. Also accept PEM.
    section = re.split(r"(?m)^Certificate chain\s*$", out, maxsplit=1)[-1]
    section = re.split(r"(?m)^---\s*$", section, maxsplit=1)[0]
    return tuple(
        re.findall(
            r"(?ms)^-----BEGIN CERTIFICATE-----\r?\n.*?^-----END CERTIFICATE-----\r?$", section
        )
    )


def _cert_curve(value):
    return {
        "prime256v1": "P-256",
        "secp256r1": "P-256",
        "p-256": "P-256",
        "1.2.840.10045.3.1.7": "P-256",
        "secp384r1": "P-384",
        "p-384": "P-384",
        "1.3.132.0.34": "P-384",
        "secp521r1": "P-521",
        "p-521": "P-521",
        "1.3.132.0.35": "P-521",
    }.get(value.lower(), value)


@lru_cache(maxsize=256)
def _tls_certificate_values(pem, openssl, timeout):
    # Only cache successful parses, never retry-dependent errors.
    result = run_command(
        [
            openssl,
            "x509",
            "-noout",
            "-nameopt",
            "RFC2253",
            "-subject",
            "-issuer",
            "-sha256",
            "-fingerprint",
            "-text",
        ],
        input_text=pem + "\n",
        timeout=timeout,
        env=dict(os.environ, LC_ALL="C"),
    )
    if result.returncode:
        raise ValueError("openssl x509 failed")
    body = result.stdout
    subject = first_match(r"^subject=[ \t]*([^\r\n]*)", body)
    issuer = first_match(r"^issuer=[ \t]*([^\r\n]*)", body)
    fingerprint = first_match(r"^sha256 Fingerprint=([0-9a-f:]+)", body).replace(":", "").lower()
    # Only look for a curve in the SubjectPublicKeyInfo, not in extensions.
    spki = body.partition("Subject Public Key Info:")[2].split("X509v3 extensions:", 1)[0]
    public_key = first_match(r"^\s*Public Key Algorithm:[ \t]*(\S+)", spki)
    curve = first_match(r"^\s*NIST CURVE:[ \t]*(\S+)", spki) or first_match(
        r"^\s*ASN1 OID:[ \t]*(\S+)", spki
    )
    bits = first_match(r"^\s*Public-Key:[ \t]*\((\d+) bit", spki)
    signature = first_match(r"^\s*Signature Algorithm:[ \t]*([^\r\n]+)", body)
    ca = first_match(r"^[ \t]*X509v3 Basic Constraints:[^\n]*\n[ \t]*CA:(TRUE|FALSE)\b", body)
    error = ""
    if not public_key or len(fingerprint) != 64:
        error = "certificate fields incomplete"
    elif public_key.lower() == "id-ecpublickey" and not curve:
        error = "unknown EC parameters"
    return dict(
        public_key=public_key,
        issuer_signature=signature,
        curve=_cert_curve(curve),
        bits=int(bits) if bits else None,
        subject=subject,
        issuer=issuer,
        fingerprint=fingerprint,
        is_ca=ca.upper() == "TRUE" if ca else None,
        self_issued=bool(subject and subject == issuer),
        read_error=error,
    )


def inspect_tls_certificates(out, args):
    """Inspect the received list. Self-issued CA names suggest a root, never trust."""
    chain = []
    for index, pem in enumerate(_tls_pems(out)):
        try:
            cert = _tls_certificate_values(pem, args.pqc_openssl, args.pqc_timeout).copy()
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            cert = dict(
                public_key="",
                issuer_signature="",
                curve="",
                bits=None,
                subject="",
                issuer="",
                fingerprint="",
                is_ca=None,
                self_issued=False,
                read_error=type(exc).__name__,
            )
        role = "leaf"
        if index:
            role = "unknown" if cert["read_error"] else "additional"
            if cert["is_ca"]:
                role = "root" if cert["self_issued"] else "intermediate"
        cert.update(role=role, source="sent", trust_anchor=False)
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

    cafile = getattr(args, "pqc_ca_file", None)
    report = dict(
        status="unavailable",
        chain=[],
        diagnostic="",
        trust_source="ca_file" if cafile else "python_default",
    )
    pems = _tls_pems(out)
    if not pems:
        return dict(report, diagnostic="no peer certificate")
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import Encoding
        from cryptography.x509.verification import PolicyBuilder, VerificationError
    except (ImportError, OSError):
        return dict(report, diagnostic="optional cryptography >= 42 unavailable")
    try:
        store, skipped = _tls_trust_store(cafile)
        report["skipped_anchors"] = skipped
        try:
            name = x509.IPAddress(ipaddress.ip_address(host))
        except ValueError:
            name = x509.DNSName(host.rstrip(".").encode("idna").decode("ascii"))
        certs = [x509.load_pem_x509_certificate(p.encode("ascii")) for p in pems]
        verifier = PolicyBuilder().store(store).build_server_verifier(name)
        path = verifier.verify(certs[0], certs[1:])
        pem_path = "".join(c.public_bytes(Encoding.PEM).decode("ascii") for c in path)
        parsed = inspect_tls_certificates(pem_path, args)
        if not parsed or len(parsed) != len(path):
            return dict(report, diagnostic="path metadata unavailable")
        for i, item in enumerate(parsed):
            item.update(
                source="verified",
                trust_anchor=(i == len(path) - 1),
                role="leaf" if i == 0 else "root" if i == len(path) - 1 else "intermediate",
            )
        return dict(report, status="verified", chain=parsed)
    except VerificationError as exc:
        return dict(report, status="failed", diagnostic=str(exc)[:350])
    except Exception as exc:
        # An optional backend or an unsupported key must not abort the scan.
        return dict(report, diagnostic=(type(exc).__name__ + ": " + str(exc))[:350])


# Explicit allowlists: a name containing 'pq' is not proof of PQ security.
