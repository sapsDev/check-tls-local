"""Check one TLS connection for P-256 across exchange, signing key and trust path."""

from __future__ import annotations

import re

from .runtime import plain_text

# Keep an explicit allowlist. Newly discovered hybrids could contain P-256.
_PQ_GROUPS = ("X25519MLKEM768", "SecP384r1MLKEM1024", "MLKEM768", "MLKEM1024", "MLKEM512")
_CLASSICAL_GROUPS = (
    "X25519",
    "X448",
    "secp384r1",
    "secp521r1",
    "ffdhe2048",
    "ffdhe3072",
    "ffdhe4096",
)
_SIGNATURES = (
    "ecdsa_secp384r1_sha384",
    "ecdsa_secp521r1_sha512",
    "ed25519",
    "ed448",
    "rsa_pss_rsae_sha256",
    "rsa_pss_rsae_sha384",
    "rsa_pss_rsae_sha512",
    "rsa_pss_pss_sha256",
    "rsa_pss_pss_sha384",
    "rsa_pss_pss_sha512",
    # TLS 1.3 can use these for the certificates in an RSA path.
    "rsa_pkcs1_sha256",
    "rsa_pkcs1_sha384",
    "rsa_pkcs1_sha512",
    "mldsa44",
    "mldsa65",
    "mldsa87",
)
_P256_NAMES = {"p-256", "prime256v1", "secp256r1", "nistp256", "1.2.840.10045.3.1.7"}
_OTHER_CURVES = {"secp384r1", "secp521r1", "p-384", "p-521"}
_OTHER_GROUPS = (
    _OTHER_CURVES
    | {"dh", "ffdhe6144", "ffdhe8192"}
    | {g.lower() for g in _PQ_GROUPS + _CLASSICAL_GROUPS}
)


def allowed_groups(groups, *, classical=False):
    """Select one class of exchanges. Neither includes P-256 in any form."""
    offered = {g.lower() for g in groups}
    choices = _CLASSICAL_GROUPS if classical else _PQ_GROUPS
    return [g for g in choices if g.lower() in offered]


def allowed_signatures(signatures):
    """Recognized signing schemes for the constrained TLS 1.3 test."""
    offered = {s.lower() for s in signatures}
    matches = [s for s in _SIGNATURES if s in offered]
    # RSA PKCS#1 v1.5 alone cannot sign the TLS 1.3 handshake.
    return matches if any(not s.startswith("rsa_pkcs1_") for s in matches) else []


def _known_key(cert):
    if cert.get("read_error"):
        return False
    algorithm = (cert.get("public_key") or "").lower()
    if algorithm == "id-ecpublickey":
        return (cert.get("curve") or "").lower() in _OTHER_CURVES
    return algorithm in {
        "rsaencryption",
        "rsassapss",
        "rsa",
        "ed25519",
        "ed448",
        "ml-dsa-44",
        "ml-dsa-65",
        "ml-dsa-87",
    }


def _failed_attempt(probe):
    text = plain_text(probe.get("diagnostic") or "Handshake incomplete")
    alert = re.search(r"alert(?: number)? (\d+)", text, re.I)
    if alert:
        return "TLS alert " + alert[1] + " on this attempt"
    if re.search(r"cannot be set|unknown option|unknown group|call to .* failed", text, re.I):
        return "Local TLS client rejected the requested options"
    return text[:110]


def p256_free_status(probe):
    """Describe one handshake only. A positive result does not imply a PQ exchange.

    The local path includes its trust anchor. Extra certificates outside that
    path do not participate in the check. An ECDSA certificate signature hash
    does not identify the issuer curve. Inspect the issuer's public key instead.
    """
    if not probe or probe.get("skipped"):
        return "Not tested", (probe or {}).get("diagnostic") or "No handshake recorded"
    if not probe.get("complete"):
        return "Unknown", _failed_attempt(probe)

    group = (probe.get("group") or "").lower()
    signature = (probe.get("signature") or "").lower()
    if group in _P256_NAMES or group == "secp256r1mlkem768":
        return "No", "P-256 in the key exchange"
    # In TLS 1.2 the ECDSA scheme identifies the hash, not the curve.
    if probe.get("protocol") == "TLSv1.3" and signature == "ecdsa_secp256r1_sha256":
        return "No", "P-256 server signature"
    sent = probe.get("chain") or []
    path = probe.get("verified_path") or {}
    chain = path.get("chain") if path.get("status") == "verified" else []
    if sent and (sent[0].get("curve") or "").lower() in _P256_NAMES:
        return "No", "P-256 server key"
    for index, cert in enumerate(chain or []):
        if (cert.get("curve") or "").lower() in _P256_NAMES:
            return "No", "P-256 CA key in the verified path" if index else "P-256 server key"
    if not probe.get("verified"):
        return "Unknown", "Server identity unverified"
    if group not in _OTHER_GROUPS:
        return "Unknown", "Key exchange group missing or unrecognized"
    if signature not in _SIGNATURES and signature not in {
        "rsa-pss",
        "rsa",
        "ecdsa",
        "ecdsa_secp256r1_sha256",
        "ml-dsa-44",
        "ml-dsa-65",
        "ml-dsa-87",
    }:
        return "Unknown", "Server signature missing or unrecognized"
    if not chain:
        reason = plain_text(path.get("diagnostic", ""))
        return "Unknown", reason[:110] or "No independently verified certificate path"
    if not (chain[-1].get("trust_anchor") or chain[-1].get("role") == "root"):
        return "Unknown", "Trust anchor missing from the verified path"
    if (
        sent
        and sent[0].get("fingerprint")
        and sent[0]["fingerprint"] != chain[0].get("fingerprint")
    ):
        return "Unknown", "Verified path has a different server certificate"
    if not all(_known_key(cert) for cert in chain):
        return "Unknown", "Incomplete or unrecognized certificate key details"
    return "Yes", "No P-256 in the exchange, server key or locally verified path"
