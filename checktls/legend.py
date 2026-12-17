"""Shared explanations and counts for terminal and HTML views."""

from __future__ import annotations

# Plain text and HTML share the same legend, including counts by endpoint.
_STATUS_HELP = {
    "ACTION": "Investigate a confirmed finding.",
    "UNKNOWN": "Resolve missing or inconclusive checks.",
    "PLAN": "Schedule a review or change.",
    "OK": "No action needed for these checks.",
}


def _status_counts(report):
    for status, meaning in _STATUS_HELP.items():
        yield status, meaning, sum(row["status"] == status for row in report["endpoints"])


def _report_size(report):
    def count(items, noun):
        return f"{len(items)} {noun}" + ("" if len(items) == 1 else "s")

    return count(report["services"], "service") + " · " + count(report["endpoints"], "endpoint")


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
    if any(s["details"] for s in services):
        explanation = "Yes means a post-quantum key exchange succeeded."
        if any(e["possible"] == "Offered" for e in rows):
            explanation += " Offered means the server advertised it."
        if any(e["possible"] == "Unproven" for e in rows):
            explanation += " Unproven means no PQ handshake succeeded in these tests."
        yield "PQ support", explanation
        yield (
            "Default / Identity",
            "Key exchange chosen automatically and server verification on that connection.",
        )
        meaning = "Elliptic curve flagged for review."
        if any("CA" in e["p256"] for e in rows):
            meaning += " CA means certificate authority."
        if any("Option" in e["p256"] for e in rows):
            meaning += " Option means a separate test confirmed support."
        yield "P-256", meaning
    if any(s["baseline"] for s in services):
        yield (
            "Grade / Left",
            "testssl.sh grade and days to expiry apply to a hostname and port. A dash means no result.",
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
    return f"{passed}/{len(checks)} endpoints met the PQ policy. Of those, {verified} also verified server identity."


def _exit_summary(report):
    reason = ", ".join(report["exit_reasons"]) or "all required checks passed"
    return f"Exit code {report['exit_code']} · {reason}."
