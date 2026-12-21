"""Translate per-handshake evidence into operator questions and next steps."""

from __future__ import annotations

import re
from collections import Counter

from .evidence import describe_key, probe_rows, report_short_error
from .p256free import p256_free_status
from .probes import pq_category, pq_is_signature

# TLS alert descriptions are assigned by the protocol, not scanner error codes.
ALERTS = {
    "40": "No acceptable combination of handshake parameters. Compare the requested test with the automatic connection.",
    "42": "A certificate could not be validated. Check the peer's certificate diagnostics.",
    "43": "Unsupported certificate type. Check the accepted key and signature algorithms.",
    "44": "Certificate revoked. Identify the certificate and replace it.",
    "45": "Certificate outside its validity period. Check the dates and clock.",
    "46": "Unspecified certificate error. Check validation logs.",
    "47": "Invalid or inconsistent handshake parameters. Check client and server logs.",
    "48": "Unknown certificate authority. Check the chain and trust store.",
    "70": "Protocol version rejected. Check TLS 1.3 on the listener for the requested name and port.",
    "71": "Server requires stronger security parameters. Compare the allowed algorithms.",
    "80": "Internal TLS error. Check the TLS service logs.",
    "112": "Server name unrecognized. Check the virtual host and server name.",
    "116": "Client certificate required. Confirm the mutual TLS policy.",
    "120": "No common application protocol. Check the protocols offered by each side.",
}


def alert_number(probe):
    if not probe or probe.get("complete"):
        return ""
    match = re.search(r"\balert(?: number)?\s+(\d+)\b", probe.get("diagnostic") or "", re.I)
    return match[1] if match else ""


def alert_rows(record):
    if record["protocol"] != "TLS":
        return
    groups = record.get("forced_probes") or {}
    counts = Counter()
    for name, probe in probe_rows(record):
        number = alert_number(probe)
        if number:
            counts["PQ group trials" if name in groups else name, number] += 1
    for (label, number), count in counts.items():
        yield (
            label,
            number,
            count,
            (
                "This request required a PQ signature. Its failure leaves successful PQ key exchanges intact."
                if number == "40" and label == "PQ signature"
                else "This attempt requested TLS 1.2. The peer rejected that version."
                if number == "70" and label == "P-256 TLS 1.2"
                else ALERTS.get(number, "Check the TLS alert registry and the peer logs.")
            ),
        )


def _is_pq(probe, protocol):
    return bool(
        probe.get("complete")
        and pq_category(protocol, probe.get("group") or "") in ("ML-KEM", "SNTRUP")
    )


def _verified_pq(record, info):
    if record.get("verified_groups"):
        return "Yes"
    if record.get("successful_groups"):
        return "Unverified"
    if info["pq_result"] in ("Inconclusive", "Not tested", "Offer only"):
        return info["pq_result"]
    if record["protocol"] == "TLS" and "X25519MLKEM768" not in (record.get("forced_probes") or {}):
        return "Unknown"
    return "Failed"


def _tone(answer):
    if answer == "Yes":
        return "good"
    if answer in ("No", "Failed"):
        return "warn"
    return "muted" if answer == "–" else "unknown"


def connection_answers(record, info):
    """Possible needs one witnessed connection. Never join evidence across attempts."""
    proto = record["protocol"]
    auto = record.get("default_probe") or {}
    pq_auto = "Unknown"
    if _is_pq(auto, proto):
        pq_auto = "Yes" if auto.get("verified") else "Unverified"
    elif auto.get("complete") and record.get("default") == "CLASSICAL":
        pq_auto = "No"
    works = _verified_pq(record, info)
    free_works = free_auto = combined = combined_auto = "–"
    proof = free_reason = "–"
    if proto == "TLS":
        free_auto, free_reason = p256_free_status(auto)
        # A rejected constrained request is not proof that no alternative exists.
        free_works = combined = "Unknown"
        combined_auto = "No" if "No" in (pq_auto, free_auto) else "Unknown"
        if pq_auto == free_auto == "Yes":
            combined_auto = "Yes"
        for name, probe in probe_rows(record):
            if p256_free_status(probe)[0] != "Yes":
                continue
            free_works = "Yes"
            if _is_pq(probe, proto):
                proof = name
                combined = "Yes"
                break
        if combined != "Yes" and works == "Failed":
            combined = "Failed"
    values = dict(
        pq_works=works,
        pq_auto=pq_auto,
        free_works=free_works,
        free_auto=free_auto,
        combined_works=combined,
        combined_auto=combined_auto,
        combined_proof=proof,
        free_reason=free_reason,
    )
    for key in (
        "pq_works",
        "pq_auto",
        "free_works",
        "free_auto",
        "combined_works",
        "combined_auto",
    ):
        values[key + "_tone"] = _tone(values[key])
    return values


def trial_summary(record):
    """Report the constrained trial separately, even when automatic already succeeded."""
    probe = record.get("p256_free_probe")
    answer, reason = p256_free_status(probe)
    if not probe:
        return "Not run", "–", "Use --test-without-p256 for a separate TLS 1.3 trial."
    if not probe.get("complete") and not probe.get("skipped"):
        reason = report_short_error(probe.get("diagnostic"))
        if alert_number(probe):
            answer = "Failed"
    if answer == "Yes" and not _is_pq(probe, "TLS"):
        answer, reason = "Unknown", "The requested PQ exchange was not confirmed."
    return answer, probe.get("signature") or "–", reason


def classical_summary(record):
    probe = record.get("classical_free_probe")
    if not probe:
        return "–"
    if probe.get("skipped"):
        return "Skipped · " + probe["diagnostic"]
    answer, reason = p256_free_status(probe)
    if answer == "Yes":
        return "Yes · " + probe.get("group", "")
    return ("Failed" if alert_number(probe) else answer) + " · " + reason


def layer_rows(record, info):
    """Walk the ordinary connection in the order an administrator can check it."""
    auto = record.get("default_probe") or {}
    tls = record["protocol"] == "TLS"
    if not auto.get("complete"):
        yield (
            "Connection",
            "Incomplete",
            report_short_error(record.get("diagnostic") or auto.get("diagnostic")),
        )
        return
    yield (
        "Key exchange",
        info["auto_exchange"],
        {
            "Yes": "PQ exchange and verified identity",
            "Unverified": "PQ exchange, identity unverified",
            "No": "Classical exchange",
        }.get(info["pq_auto"], "Unknown exchange"),
    )
    signature = auto.get("signature") or "–"
    message = "PQ signature" if pq_is_signature(signature) else "Other or unknown signature"
    if re.search(r"rsa|ecdsa|ed25519|ed448|dsa", signature, re.I) and not pq_is_signature(
        signature
    ):
        message = "Classical signature"
    yield "Server signature" if tls else "Host key", signature, message
    if not tls:
        return
    path = auto.get("verified_path") or {}
    chain = path.get("chain") if path.get("status") == "verified" else []
    if chain:
        yield (
            "Verified path",
            " → ".join(describe_key(c) for c in chain),
            "Server first, local trust anchor last",
        )
    else:
        yield (
            "Verified path",
            "Unknown",
            "See cert and findings for the limits of local path validation.",
        )
    yield "Data encryption", auto.get("cipher") or "Unknown", "Cipher suite on this connection"
    yield "Without P-256", info["free_auto"], info["free_reason"]


def _pq_action(record, info):
    if record["protocol"] == "SSH":
        return (
            "Check the SSH daemon's supported exchanges and effective KexAlgorithms. Enable mlkem768x25519-sha256 if supported.",
            "Verify a PQ exchange with a trusted host key.",
        )
    if info["pq_result"] == "Failed (70)":
        return (
            "Check TLS 1.3 at the proxy or service that terminates TLS. Enable it for this hostname and port before changing groups.",
            "Retry with TLS 1.3, then verify X25519MLKEM768.",
        )
    if not (record.get("forced_probes") or {}).get("X25519MLKEM768"):
        return (
            "Check the scanner with --check-tools --services https. Confirm X25519MLKEM768 support before changing the server.",
            "Repeat from a capable client.",
        )
    return (
        "Check the TLS library and groups on the proxy or service that terminates TLS. Enable X25519MLKEM768 where supported.",
        "Retry on this address. Look for X25519MLKEM768 and Verified.",
    )


def action_advice(issue, record, info):
    """Name the control point and what to check after a change, including on replay."""
    code = issue["code"]
    if code.startswith("H2_"):
        verify = {
            "H2_FORBIDDEN": "Neither ALPN offer should select h2. Confirm HTTP/2 = No.",
            "H2_HEAD": "Look for an HTTP/2 status code in alpn.",
            "H2_UNKNOWN": "Repeat the check. Inspect both offers in alpn.",
        }.get(code, "Confirm HTTP/2 = Yes and server SETTINGS in alpn.")
        return issue["action"], verify
    if code == "NO_PQ" and record:
        return _pq_action(record, info)
    if code == "DEFAULT_CLASSIC":
        return (
            "Compare group order and key shares on the client and listener. PQ worked in a separate test.",
            "PQ Auto should read Yes.",
        )
    if code == "P256_KEX":
        if record and record.get("p256_kex") != "DEFAULT":
            return (
                "P-256 was optional. Retain it for compatibility unless your policy forbids offering it.",
                "Check the automatic exchange separately.",
            )
        return (
            "Check group preferences. Enable a compatible exchange without P-256 on the listener and client.",
            "Verify the new automatic group.",
        )
    if code in ("P256_CA", "P256_LEAF", "P256_CA_SENT") and record:
        if info["combined_works"] == "Yes":
            return (
                "A verified PQ connection without P-256 already worked. Compare client and certificate selection before changing keys.",
                "See routes for the successful attempt.",
            )
        if info["free_works"] == "Yes":
            return (
                "A verified connection without P-256 worked. Check the PQ group separately before replacing keys.",
                "Verify both goals on the same connection in routes.",
            )
        if code == "P256_CA_SENT":
            return (
                "Check the actual trust path. An extra certificate sent by the server may be unused.",
                "Inspect the verified path in layers.",
            )
        if code == "P256_CA":
            action = (
                "If avoiding P-256 is required, ask the issuer for a chain without P-256 CA keys."
            )
        else:
            action = "If avoiding P-256 is required, check for an alternate certificate. Provision a compatible non-P-256 key if needed."
        if not record.get("p256_free_probe"):
            action = "First run --test-without-p256. " + action
        elif record["p256_free_probe"].get("skipped"):
            action = "The restricted test was skipped. Check the local client and try again before replacing certificates."
        return action, "Check Both in routes on every address."
    if code == "REVOCATION":
        return (
            "Check the issuer response and access to its revocation service from this scanner.",
            "Confirm the status in validity.",
        )
    if code == "RENEW_SOON":
        return (
            "Check the renewal job and deployment schedule.",
            "Confirm a later expiry after renewal.",
        )
    if code in ("EXPIRY", "VALIDITY", "REVOKED"):
        return issue["action"], "Recheck dates, identity and revocation after deployment."
    if code in ("TOOL", "CLIENT", "P256_UNKNOWN"):
        return issue["action"], "Check local capabilities before retesting."
    if code == "CHAIN_LIMIT":
        return (
            "Check cryptography 42+ in this Python environment and the local trust roots.",
            "Confirm an independent path in layers.",
        )
    return issue["action"], "Repeat the affected check."
