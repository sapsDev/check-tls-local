"""Combine findings into service verdicts and per-address overview rows."""

from __future__ import annotations

from datetime import datetime, timezone

from . import SCRIPT_VERSION
from .evidence import add_issue, assess_address, baseline_report
from .exchange import exchange_view, p256_overview
from .legend import _revocation_tone
from .revocation import label as revocation_label
from .tables import baseline_result, detail_tables
from .web import http2_result, web_overview


def report_endpoint(key):
    protocol, host, port = key
    endpoint = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    return f"{protocol} {endpoint}"


STATUS_ORDER = ("ACTION", "UNKNOWN", "REVIEW", "PLAN", "OK")
STATUS_TONE = {
    "ACTION": "bad",
    "UNKNOWN": "unknown",
    "PLAN": "warn",
    "REVIEW": "warn",
    "OK": "good",
}
TONE_STATUS = {tone: status for status, tone in STATUS_TONE.items() if status != "PLAN"}
ADDRESS_FIELDS = ("possible", "standard", "identity", "p256")
POLICY_DATE = "2026-12-21"


SHORT_ACTION = {
    "H2_REQUIRED": "Enable HTTP/2",
    "H2_FORBIDDEN": "Disable HTTP/2",
    "H2_FAILED": "Check HTTP/2 framing",
    "H2_UNKNOWN": "Check web connection",
    "H2_HEAD": "Check HTTP/2 response",
    "REVOKED": "Replace certificate",
    "VALIDITY": "Check validity",
    "EXPIRY": "Renew certificate",
    "DNS": "Check DNS",
    "TCP": "Check port",
    "TIMEOUT": "Check network path",
    "SSH_TRUST": "Verify fingerprint",
    "SSH_UNPINNED": "Use known_hosts",
    "IDENTITY": "Check trust",
    "CERT": "Check certificate",
    "P256_CA": "Review CA chain",
    "P256_CA_SENT": "Check chain",
    "P256_LEAF": "Check alternate certificate",
    "P256_HOST": "Replace host key",
    "P256_KEX": "Check group preferences",
    "NO_PQ": "Check PQ support",
    "RENEW_SOON": "Check renewal job",
    "P256_HYBRID": "Check hybrid group",
    "FREE_TRIAL": "Review restricted test",
    "CLIENT_GROUP": "Check local OpenSSL",
    "P256_UNKNOWN": "Check P-256 test",
    "PQ_TRUST": "Check PQ identity",
    "POLICY_TRUST": "Verify required group",
    "CLIENT": "Check test client",
    "INCONCLUSIVE": "Retry test",
    "DEFAULT_CLASSIC": "Check preferences",
    "REVOCATION": "Check revocation",
    "POLICY": "Check ML-KEM",
    "ENGINE": "Check testssl.sh",
    "OFFER": "Check offer",
    "DEFAULT": "Check connection",
    "TOOL": "Check local tools",
    "MIXED": "Compare addresses",
    "CHAIN_LIMIT": "Check trust path",
    "FINDING": "Fix TLS finding",
    "GRADE": "Review TLS grade",
    "FINDING_REVIEW": "Review findings",
}


def issue_verdict(issues):
    """Summarize priority-sorted findings in the main table."""
    if not issues or issues[0]["tone"] == "info":
        return "OK", "No action needed"
    top = issues[0]
    action = SHORT_ACTION.get(top["code"], top["title"])
    if top["code"] in {"P256_CA", "P256_LEAF"}:
        codes = {item["code"] for item in issues}
        if {"P256_CA", "P256_LEAF"} <= codes:
            action = "Check certificate options"
        elif {"P256_CA_SENT", "P256_LEAF"} <= codes:
            action = "Review key and chain"
    return TONE_STATUS[top["tone"]], action


def endpoint_rows(services, records, results):
    """Project the saved evidence into one row per address without contacting DNS.

    Baseline checks belong to a (host, port) pair. Only probe observations
    belong to individual IPs. The aggregate MIXED warning is service-wide.
    """
    import ipaddress

    index = {(r["protocol"], r["host"], r["port"], r["address"]): r for r in records}
    baseline = {("TLS", r.local.host, r.local.port): r for r in results}
    rows = []
    for number, service in enumerate(services, 1):
        key = service["protocol"], service["host"], service["port"]
        base = baseline.get(key)
        web = base.local.web if base else {}
        rev = base.local.revocation if base else None
        rev_label = revocation_label(rev.status) if rev else "–"
        outcome, tone = baseline_result(base)
        details = service["details"]
        items = [(d["address"], d) for d in details]
        if not items:
            items = [(ip, None) for ip in service.get("resolved_addresses", [])] or [("-", None)]
        for address, detail in items:
            try:
                family = "IPv" + str(ipaddress.ip_address(address).version)
                scope = "probe" if detail else "dns"
            except ValueError:
                family, scope, address = "?", "unknown", "Unresolved"
            row = {
                k: service[k]
                for k in (
                    "host",
                    "port",
                    "protocol",
                    "service_type",
                    "grade",
                    "life",
                    "status",
                    "action",
                )
            }
            row.update(
                number=number,
                revocation=rev_label,
                revocation_tone=_revocation_tone(rev_label),
                revocation_checked=bool(rev and rev.status != "OFF"),
                tls_baseline=outcome,
                tls_baseline_tone=tone,
                address=address,
                address_scope=scope,
                family_port=family + ":" + str(service["port"]),
            )
            for key in ADDRESS_FIELDS:
                if detail:
                    row[key], row[key + "_tone"] = detail[key]
                else:
                    row[key], row[key + "_tone"] = service[key], service[key + "_tone"]
            if detail:
                record = index[
                    service["protocol"], service["host"], service["port"], detail["address"]
                ]
                row.update(exchange_view(record, detail))
                row.update(p256_overview(record, detail, service["issues"]))
            else:
                row.update(
                    pq_works="–",
                    pq_auto="–",
                    free_works="–",
                    free_auto="–",
                    pq_result="Off",
                    pq_result_tone="muted",
                    auto_exchange="–",
                    negotiated_protocol="–",
                    pq_trials="–",
                    p256_exchange="–",
                    p256_keys="–",
                )
            row.update(web_overview(web.get(address, [])))
            if row["web_checked"] and not detail:
                row["address_scope"] = "web"
            if len(items) > 1:
                relevant = [
                    finding
                    for finding in service["issues"]
                    if finding["code"] != "MIXED" and finding["address"] in ("", address)
                ]
                row["status"], row["action"] = issue_verdict(relevant)
            if detail and row["action"] in (
                "Phase out P-256",
                "Replace key and chain",
                "Replace server key",
                "Check certificate options",
                "Check alternate certificate",
            ):
                if row["free_auto"] == "Yes":
                    row["action"] = "Review optional P-256"
                elif row["combined_works"] == "Yes":
                    row["action"] = "Check automatic selection"
                elif record.get("p256_free_probe"):
                    row["action"] = "Check alternative path"
                else:
                    row["action"] = "Test without P-256"
            if row["action"] == "Check PQ support":
                if row["protocol"] == "SSH":
                    row["action"] = "Check SSH KexAlgorithms"
                elif row["pq_result"] == "Failed (70)":
                    row["action"] = "Check TLS 1.3"
                elif row["pq_result"] == "Failed (40)":
                    row["action"] = "Check X25519MLKEM768"
            row.update(
                pq_policy_met=detail["meets_policy"] if detail else None,
                pq_policy_verified=detail["meets_verified_policy"] if detail else None,
            )
            rows.append(row)
    return rows


def set_service_metadata(service, local, label=None, http_mode="auto", one_address=False):
    """Keep the configured application separate from the transport used to test it."""
    if service["protocol"] == "SSH":
        kind = "SSH"
    elif label:
        kind = label
    elif http_mode == "yes" or (local and local.http_detected):
        kind = "HTTPS"
    else:
        kind = "TLS"
    addresses = local.addresses if local else []
    service.update(
        service_type=kind,
        resolved_addresses=addresses[:1] if one_address else addresses,
        name=report_endpoint((kind, service["host"], service["port"])),
    )


def _prioritize(issues):
    """Deduplicate on issue code and address. Preserve the first occurrence.

    Optional path construction must not hide a confirmed migration need.
    """
    unique = {}
    for item in issues:
        unique.setdefault((item["code"], item["address"]), item)

    def priority(item):
        level = {"bad": 0, "unknown": 1, "warn": 2, "info": 4}[item["tone"]]
        return (3 if item["code"] == "CHAIN_LIMIT" else level, item["rank"])

    return sorted(unique.values(), key=priority)


def _assess_web(local, policy, issues, one_address):
    """Grade HTTP/2 separately from PQ and certificate checks, once per IP."""
    passed = True
    addresses = local.addresses[:1] if one_address else local.addresses
    if not addresses and policy != "report":
        add_issue(
            issues,
            11,
            "unknown",
            "H2_UNKNOWN",
            "No HTTP/2 measurements",
            "Resolve connection errors and repeat the HTTPS check.",
        )
        return False
    for ip in addresses:
        attempts = local.web.get(ip, [])
        if not attempts and policy == "report":
            continue
        state = http2_result(attempts) if attempts else "Unknown"
        if policy == "forbid" and state in ("Yes", "Failed"):
            passed = False
            add_issue(
                issues,
                9,
                "bad",
                "H2_FORBIDDEN",
                "h2 selected despite HTTP/2 shutdown policy",
                "Remove h2 from ALPN on the TLS listener, including proxies and load balancers.",
                ip,
            )
        elif state == "No" and policy == "require":
            passed = False
            add_issue(
                issues,
                9,
                "bad",
                "H2_REQUIRED",
                "Neither offer negotiated h2",
                "Check HTTP/2 support and enable h2 in the HTTPS listener's ALPN list.",
                ip,
            )
        elif state == "Failed":
            passed = False
            add_issue(
                issues,
                9,
                "bad" if policy == "require" else "warn",
                "H2_FAILED",
                "h2 selected without a valid HTTP/2 preface",
                "Check the HTTP/2 listener and proxy protocol settings. See alpn for the connection error.",
                ip,
            )
        elif state == "Unknown":
            passed = False
            add_issue(
                issues,
                12,
                "unknown",
                "H2_UNKNOWN",
                "HTTP/2 check inconclusive",
                "Check Python ALPN, the trust store and connectivity. See alpn for the failed attempt.",
                ip,
            )
        elif state == "Yes" and attempts[-1]["error"]:
            add_issue(
                issues,
                19,
                "warn",
                "H2_HEAD",
                "HTTP/2 confirmed, HEAD / inconclusive",
                "Inspect the HTTP/2 application and proxy logs for this request.",
                ip,
            )
    return passed


def service_report(key, local, records, args):
    issues = []
    baseline = baseline_report(local, args, issues)
    details = [assess_address(r, args, issues) for r in records]
    label = getattr(args, "service_types", {}).get(key) if args.services else None
    web_policy_met = None
    if local and (label == "HTTPS" or (not args.services and args.http_mode != "no")):
        web_ok = _assess_web(local.local, args.http2_policy, issues, args.one_address)
        if args.http2_policy != "report":
            web_policy_met = web_ok
    service = dict(
        protocol=key[0],
        host=key[1],
        port=key[2],
        baseline=baseline,
        http2_policy_met=web_policy_met,
        details=details,
        grade=local.testssl.worst_grade if local and local.testssl else "–",
        life=(str(local.local.days_left) + "d")
        if local and local.local.days_left is not None
        else "–",
    )
    for field in ADDRESS_FIELDS:
        values = [d[field] for d in details]
        if not values:
            value, tone = ("Off", "muted")
        elif all(v == values[0] for v in values):
            value, tone = values[0]
        else:
            value = (
                "Partial" if field == "possible" and any(v[0] == "Yes" for v in values) else "Mixed"
            )
            tone = "bad" if any(v[1] == "bad" for v in values) else "warn"
            add_issue(
                issues,
                10,
                "warn",
                "MIXED",
                "Results differ across addresses",
                "Check IPv4, IPv6, and each backend separately.",
            )
        service[field], service[field + "_tone"] = value, tone
    if not details:
        if local and local.local.verified:
            service.update(identity="Verified", identity_tone="good")
        else:
            service.update(identity="Unknown", identity_tone="unknown")
    issues = _prioritize(issues)
    state, action = issue_verdict(issues)
    service.update(
        status=state,
        action=action,
        issues=issues,
        pq_policy_met=all(r["passed"] for r in records) if records else None,
        pq_policy_verified=all(r.get("policy_identity_verified") for r in records)
        if records
        else None,
    )
    label = label or next((r["service_type"] for r in records if r.get("service_type")), None)
    set_service_metadata(
        service, local.local if local else None, label, args.http_mode, args.one_address
    )
    return service


def build_admin_report(results, pq_results, args, clients):
    local = {("TLS", r.local.host, r.local.port): r for r in results}
    by_service = {}
    for r in pq_results:
        by_service.setdefault((r["protocol"], r["host"], r["port"]), []).append(r)
    observed = dict.fromkeys([*local, *by_service])
    ordered = [k for k in getattr(args, "service_types", {}) if k in observed]
    keys = list(dict.fromkeys([*ordered, *observed]))
    services = [service_report(k, local.get(k), by_service.get(k, []), args) for k in keys]
    if args.sort == "attention":
        services.sort(key=lambda s: STATUS_ORDER.index(s["status"]))
    reasons = []
    if any(not r.passed for r in results):
        reasons.append("baseline failed")
    if args.pqc == "require" and any(not r["passed"] for r in pq_results):
        reasons.append("PQ policy unconfirmed on one or more addresses")
    if any(s["http2_policy_met"] is False for s in services):
        reasons.append("HTTP/2 policy failed or inconclusive")
    if args.strict and any(s["status"] != "OK" for s in services):
        reasons.append("at least one service requires attention")
    if pq_results:
        target = "ML-KEM" if args.pqc_policy == "nist" else "ML-KEM or SNTRUP for SSH"
        mode = "required" if args.pqc == "require" else "for information only"
        policy = f"PQ policy per tested address · {target} · {mode}"
    else:
        policy = "Baseline only · PQ and P-256 checks disabled"
    if args.http2_policy != "report":
        policy += " · HTTP/2 " + ("required" if args.http2_policy == "require" else "forbidden")
    if results and not args.demo:
        policy += (
            " · grading off" if args.tls_scan in (None, "off") else " · testssl.sh " + args.tls_scan
        )
    if args.strict:
        policy += " · strict mode"
    if args.demo:
        policy += " · simulated exit code"
    notes = []

    if pq_results:
        notes.append(
            "A post-quantum key exchange can still use a classical signature to verify the server."
        )
    if any(i["code"].startswith("P256_CA") for service in services for i in service["issues"]):
        notes.append(
            "The verified path uses local trust anchors. A browser may build a different path. Confirm the applicable CA policy before changing certificates."
        )
    if any(k[0] == "SSH" for k in by_service):
        notes.append(
            "SSH ignores personal configuration and sends no login credentials. Servers may log these checks."
        )
    if any(issue["code"] == "CHAIN_LIMIT" for service in services for issue in service["issues"]):
        notes.append(
            "Independent path validation requires Python cryptography 42 or newer and trusted root certificates."
        )
    if args.one_address:
        notes.append(
            "Address-specific checks used only the first resolved address for each service."
        )
    if not results and pq_results:
        notes.append("The run skipped certificate expiration, revocation and testssl.sh checks.")
    return dict(
        version=SCRIPT_VERSION,
        readiness=getattr(args, "readiness", []),
        generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        endpoints=endpoint_rows(services, pq_results, results),
        tables=detail_tables(services, results, pq_results, args),
        demo=args.demo,
        policy=policy,
        policy_date=POLICY_DATE,
        clients=clients,
        services=services,
        exit_code=int(bool(reasons)),
        exit_reasons=reasons,
        notes=notes,
        strict=args.strict,
    )
