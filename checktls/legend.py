"""Shared explanations and counts for terminal and HTML views."""

from __future__ import annotations

from . import SCRIPT_VERSION


def _version(report):
    source = report["version"]
    return SCRIPT_VERSION if source == SCRIPT_VERSION else f"{SCRIPT_VERSION} · saved scan {source}"


# Plain text and HTML share the same legend, including counts by endpoint.
_STATUS_HELP = {
    "ACTION": "Fix a failed requirement or urgent finding. See actions.",
    "UNKNOWN": "Resolve missing or inconclusive checks.",
    "REVIEW": "Check renewal, configuration or migration options. No immediate change implied.",
    "OK": "No action needed for these checks.",
}


def _status_counts(report):
    for status, meaning in _STATUS_HELP.items():
        yield (
            status,
            meaning,
            sum(
                (row["status"] == status or status == "REVIEW" and row["status"] == "PLAN")
                for row in report["endpoints"]
            ),
        )


def _report_size(report):
    def count(items, noun):
        return f"{len(items)} {noun}" + ("" if len(items) == 1 else "s")

    return count(report["services"], "service") + " · " + count(report["endpoints"], "endpoint")


def _revocation_tone(value, *, method=False):
    """A missing staple or distribution point is neutral for that method."""
    return {
        "Good": "good",
        "No revocation reported": "good",
        "Revoked": "bad",
        "Unknown": "unknown",
        "Unavailable": "unknown",
        "Not checked": "unknown",
        "Not provided": "muted" if method else "unknown",
    }.get(value, "muted")


def _legend(report):
    """Explain only the fields and special cases relevant to this run."""
    services = report["services"]
    rows = report["endpoints"]
    if len(rows) > len(services):
        yield "No.", "Addresses with the same number belong to one service."
    if any(e["address_scope"] == "dns" for e in rows):
        yield (
            "DNS only",
            "Addresses are listed for reference. Results apply to the hostname and port.",
        )
    if any(i["code"] == "MIXED" for s in services for i in s["issues"]):
        yield "Mixed results", "Compare all addresses for the same service."
    if any(s["baseline"] for s in services):
        yield (
            "TLS baseline",
            "Network, certificate, expiry threshold and optional grading per hostname and port. Status also covers PQ and P-256 when tested.",
        )
    if any(e.get("revocation_checked") for e in rows):
        yield (
            "Revocation",
            "One server certificate per hostname and port, shared across IP rows. Only verified, current evidence counts. Revoked overrides Good.",
        )
        yield (
            "OCSP",
            "Online Certificate Status Protocol. Stapling checks a response sent by the TLS server. Absent is neutral in this check. Direct OCSP queries the issuer’s responder.",
        )
        yield (
            "CRL",
            "Certificate Revocation List. Good means the serial number was absent from a valid list. Either OCSP or a CRL can establish Good.",
        )
        if any(t["id"] == "revocation" and t["rows"] for t in report.get("tables", [])):
            yield (
                "Method results",
                "Not provided = no supported URL. OCSP Unknown = responder could not determine status. Unavailable = no usable evidence. Update times refer to status data in UTC.",
            )
    if any(e.get("web_checked") for e in rows):
        yield (
            "ALPN",
            "Application-Layer Protocol Negotiation on a separate Python TLS connection offering h2 and http/1.1. None = no selection.",
        )
        yield (
            "HTTP/2",
            "Yes = h2 and valid SETTINGS on a verified connection, possibly with h2 alone. No = no h2 on either offer. Failed = h2 selected but protocol check failed. See alpn.",
        )
    elif report.get("saved") and any(s["baseline"] for s in services):
        yield (
            "Web",
            "No per-address ALPN results in this file. Replaying a report makes no connections.",
        )
    if any(s["details"] for s in services):
        yield (
            "PQ exchange",
            "Post-quantum key exchange protects session secrets. Server signatures and certificate keys are separate.",
        )
        yield (
            "Works",
            "Yes = verified server identity and the requested result on at least one connection. Failed = tested attempts failed. Unknown = insufficient evidence.",
        )
        yield (
            "Auto",
            "Result with this scanner’s normal algorithm list. Protocol, exchange and identity refer to this connection. Other clients may differ.",
        )
        if any(s["protocol"] == "TLS" and s["details"] for s in services):
            yield (
                "Without P-256",
                "TLS exchange, server key and locally verified certificate path. An optional offer alone does not affect this result. See routes for both goals on one connection.",
            )
        if any(r.get("pq_works") == "Unverified" for r in rows):
            yield (
                "Unverified",
                "PQ exchange succeeded, but the server’s identity was not verified on that connection.",
            )
        if any(r.get("pq_result") in ("Failed (40)", "Failed (70)") for r in rows):
            yield (
                "TLS alerts",
                "40 = handshake failed, cause unspecified. 70 = protocol version rejected. See alerts for the affected test.",
            )
    if report.get("saved") and report["version"] != SCRIPT_VERSION:
        yield (
            "Saved scan",
            "Original priorities and exit code retained. REVIEW includes former PLAN. New checks need a fresh scan.",
        )
    if any(s["baseline"] for s in services):
        yield (
            "Expires in",
            "Days remaining at scan time for the hostname and port. See validity for dates and renewal warnings.",
        )


def _scope(report):
    """Preserve historical caveats without repeating the old legend or exit policy."""
    old_legend = ("ACTION = ", "Exit code 1 for ", "PQ means post-quantum")
    for note in report["notes"]:
        if not note.startswith(old_legend):
            yield note


def _pq_summary(report):
    checks = [e for e in report["endpoints"] if e["pq_policy_met"] is not None]
    if not checks:
        return ""
    passed = sum(bool(e["pq_policy_met"]) for e in checks)
    verified = sum(bool(e["pq_policy_verified"]) for e in checks if e["pq_policy_met"])
    ordinary = [e for e in checks if e["auto_exchange"] != "–"]
    auto = sum(e["pq_result"] == "Automatic" for e in ordinary)
    trials = sum(e["pq_tests_run"] for e in checks)
    successes = sum(e["pq_tests_passed"] for e in checks)
    parts = []
    if ordinary:
        parts.append(f"Automatic PQ exchange {auto}/{len(ordinary)}")
    if trials:
        parts.append(f"Single-group PQ tests passed {successes}/{trials}")
    parts.append(f"PQ policy met on {passed}/{len(checks)} endpoints")
    if passed:
        parts.append(f"Server verified on {verified}/{passed} qualifying endpoints")
    tls = [e for e in checks if e["protocol"] == "TLS"]
    if tls:
        both = sum(e["combined_works"] == "Yes" for e in tls)
        both_auto = sum(e["combined_auto"] == "Yes" for e in tls)
        parts.append(
            f"Verified PQ without P-256 on {both}/{len(tls)} TLS endpoints ({both_auto} automatic)"
        )
    return " · ".join(parts)


def _exit_summary(report):
    reason = ", ".join(report["exit_reasons"]) or "all required checks passed"
    return f"Exit code {report['exit_code']} · {reason}."
