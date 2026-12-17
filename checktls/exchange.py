"""Summarize completed and attempted exchanges without changing the stored verdict."""

from __future__ import annotations

import re
from collections import Counter

from .decisions import connection_answers
from .evidence import report_short_error
from .probes import pq_is_p256_group


def protocol_used(probe, transport):
    if not probe or not probe.get("complete"):
        return "–"
    return (probe.get("protocol") or transport).replace("TLSv", "TLS ")


def succeeded(probe, requested):
    """A completed handshake using a different group is not a successful trial."""
    return bool(
        probe and probe.get("complete") and (probe.get("group") or "").lower() == requested.lower()
    )


def failure(probe, short=False):
    if probe.get("complete"):
        return "Other group"
    message = report_short_error(probe.get("diagnostic"))
    match = re.search(r"alert (\d+)", message)
    if match:
        number = match[1]
        if short:
            return "Alert " + number
        return {"40": "Handshake failed (40)", "70": "Version rejected (70)"}.get(number, message)
    if short:
        return "Timeout" if message == "timeout" else "Error"
    return message


def group_result(record, name):
    """Show the strongest direct evidence. Each column represents one named group."""
    default = record.get("default_probe") or {}
    forced = record.get("forced_probes") or {}
    if succeeded(default, name):
        return "Auto"
    if name in record.get("successful_groups", []):
        return "Passed"
    if name in forced:
        return "Passed" if succeeded(forced[name], name) else failure(forced[name], short=True)
    if name in default.get("offered_kex", []):
        return "Offered"
    if "pq_candidates" in record and name not in record["pq_candidates"]:
        return "Unavailable"
    if default.get("offered_kex"):
        return "No offer"
    return "Not tested"


def _result(record, detail):
    default = record.get("default_probe") or {}
    if record.get("successful_groups"):
        if detail["standard"][0] == "PQ":
            return "Automatic", "good"
        return "Test only", "warn"
    if detail["possible"][0] == "Offered":
        return "Offer only", "unknown"
    if not record.get("forced_probes"):
        if default.get("offered_kex") and detail["possible"][0] == "Unproven":
            return "No PQ offer", "warn"
        return "Not tested", "unknown"
    if detail["possible"][0] == "Unknown":
        return "Inconclusive", "unknown"
    return "None worked", "warn"


def exchange_view(record, detail):
    """Keep the ordinary connection separate from the additional one-group trials."""
    default = record.get("default_probe") or {}
    forced = record.get("forced_probes") or {}
    failures = Counter(failure(p) for name, p in forced.items() if not succeeded(p, name))
    passed = len(forced) - sum(failures.values())
    result, tone = _result(record, detail)
    # Only attribute a single TLS alert to the row if all directed tests agree.
    if result == "None worked" and record["protocol"] == "TLS" and len(failures) == 1:
        alert = next(iter(failures))
        result = {
            "Handshake failed (40)": "Failed (40)",
            "Version rejected (70)": "Failed (70)",
        }.get(alert, result)
    info = dict(
        negotiated_protocol=protocol_used(default, record["protocol"]),
        auto_exchange=detail["group"],
        auto_exchange_tone=detail["standard"][1],
        pq_result=result,
        pq_result_tone=tone,
        pq_tests_passed=passed,
        pq_tests_run=len(forced),
        pq_trials=f"{passed}/{len(forced)}" if forced else "–",
        pq_failures=", ".join(f"{n}× {reason}" for reason, n in sorted(failures.items())) or "–",
    )
    info.update(connection_answers(record, info))
    return info


def p256_version(record, key):
    """A TLS 1.2 success says nothing about TLS 1.3, and vice versa."""
    version = {"tls12": "TLSv1.2", "tls13": "TLSv1.3"}[key]
    default = record.get("default_probe") or {}
    if (
        default.get("complete")
        and default.get("protocol") == version
        and pq_is_p256_group(default.get("group"))
    ):
        return "Auto"
    probe = (record.get("p256_probes") or {}).get(key)
    if not probe:
        return "Not tested"
    if probe.get("complete") and pq_is_p256_group(probe.get("group")):
        return "Passed"
    return failure(probe, short=True)


def p256_overview(record, detail, issues):
    """Keep negotiated groups and signing keys independent, even for hybrid TLS."""
    state = record.get("p256_kex", "UNKNOWN")
    label, tone = {
        "CONFIRMED": ("Extra test", "info"),
        "DEFAULT": ("Automatic", "warn"),
        "OFFERED": ("Offered", "info"),
        "NOT_PROVEN": ("Not seen", "info"),
    }.get(state, ("Unknown", "unknown"))
    if state == "CONFIRMED" and record["protocol"] == "TLS":
        versions = [
            v
            for v, k in (("1.2", "tls12"), ("1.3", "tls13"))
            if p256_version(record, k) == "Passed"
        ]
        if versions:
            label = "TLS " + "/".join(versions)
    keys, key_tone = "None seen", "info"
    if record["protocol"] == "SSH":
        host = record.get("p256_hostkey", "UNKNOWN")
        if host in ("DEFAULT", "CONFIRMED"):
            keys, key_tone = "Host", "bad"
        elif host == "OFFERED":
            keys, key_tone = "Host offer", "warn"
        elif host == "UNKNOWN":
            keys, key_tone = "Unknown", "unknown"
    else:
        codes = {i["code"] for i in issues if i["address"] == detail["address"]}
        active = []
        if "P256_LEAF" in codes:
            active.append("Server")
        if "P256_CA" in codes:
            active.append("CA")
        elif "P256_CA_SENT" in codes:
            active.append("CA sent")
        if active:
            keys, key_tone = (
                "+".join(active),
                "warn" if codes & {"P256_CA", "P256_LEAF"} else "info",
            )
        elif "CHAIN_LIMIT" in codes or not (record.get("default_probe") or {}).get("complete"):
            keys, key_tone = "Unknown", "unknown"
    return dict(
        p256_exchange=label, p256_exchange_tone=tone, p256_keys=keys, p256_keys_tone=key_tone
    )
