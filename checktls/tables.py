"""Select and populate detail tables without changing any assessment."""

from __future__ import annotations

from .decisions import action_advice, alert_rows, classical_summary, layer_rows, trial_summary
from .evidence import certificate_rows, probe_rows, report_short_error
from .exchange import exchange_view, group_result, p256_version, protocol_used
from .model import KNOWN_SEVERITIES
from .probes import SSH_PQ_KEX, TLS_PQ_GROUPS
from .revocation import revocation_rows
from .runtime import plain_text
from .web import web_rows

ISSUE_TAG = {"bad": "X ACTION", "unknown": "? UNKNOWN", "warn": "! REVIEW", "info": "i Info"}
ADDRESS = ["No.", "IP address", "Host", "Service:Port"]
SERVICE = ["No.", "Host", "Service:Port"]
GROUP_HELP = (
    "Auto = negotiated without forcing a group. Passed = confirmed separately. "
    "Unavailable = this client could not test the group. Not tested = no attempt recorded. "
    "See Verified PQ groups for trust checks."
)
TABLE_CATALOG = {
    "actions": (
        "Next steps by service",
        "Start with ACTION. Host rows apply to the hostname and port. Rows with an IP describe one endpoint. Optional P-256 support alone needs no change.",
        ADDRESS + ["Priority", "Finding", "What to do", "How to verify"],
    ),
    "routes": (
        "TLS · PQ exchange without P-256",
        "Both goals require one verified connection with PQ exchange and no P-256 in the exchange, server key or locally verified certificate path. Proof names that attempt. The restricted test requests both. The last column shows any extra classical test, which cannot prove PQ.",
        ADDRESS
        + [
            "Both work",
            "Both auto",
            "Proof",
            "Restricted test",
            "Restricted signature",
            "Test details",
            "Classical without P-256",
        ],
    ),
    "layers": (
        "Automatic connection by layer",
        "Read down each address. The key exchange establishes secrets. The signature authenticates the server. TLS path checks use this scanner’s trust store. Data encryption is a separate step.",
        ADDRESS + ["Layer", "Observed", "Meaning"],
    ),
    "baseline": (
        "Network and TLS checks",
        "One result per hostname and port. DNS shows local name resolution. A dash under CNAME means no alias recorded. "
        "Ping is advisory. Unknown can mean an older report lacks the ping setting. "
        "Trust + name checks the certificate chain and hostname with Python. See findings for failures.",
        SERVICE
        + [
            "CNAME",
            "Ping",
            "DNS",
            "TCP",
            "Trust + name",
            "Date check",
            "Expires (UTC)",
            "Days left",
            "Revocation",
            "TLS grade",
            "Worst finding",
            "TLS baseline",
        ],
    ),
    "alpn": (
        "Web · ALPN and HTTP/2 by address",
        "Python offers h2 and http/1.1 together, then h2 alone if needed. None means no ALPN selection. "
        "HTTP/2 requires h2 and valid server SETTINGS. HEAD / is an additional application check. "
        "Even a 403 or 500 confirms the protocol. A dash means no result for this attempt.",
        ADDRESS + ["Offered", "Selected", "Web TLS", "HTTP/2", "SETTINGS", "HEAD /", "Details"],
    ),
    "names": (
        "DNS and certificate names",
        "Resolved addresses come from the local resolver. The certificate columns list the common name and recorded DNS subject alternative names. "
        "See Trust + name for the verification result.",
        SERVICE + ["Resolved IP addresses", "Common name", "DNS names in certificate"],
    ),
    "pq": (
        "Post-quantum key exchange",
        "The first connection uses the test client’s normal group list. Trials request one PQ group at a time. "
        "Verified groups require a successful server identity check on that same PQ connection.",
        ADDRESS
        + [
            "Negotiated key exchange",
            "PQ result",
            "PQ tests passed",
            "Working PQ groups",
            "Verified PQ groups",
            "Classical worked",
            "PQ test failures",
        ],
    ),
    "groups": (
        "TLS 1.3 · Post-quantum groups",
        GROUP_HELP + " Alert 40 = handshake failed. Alert 70 = protocol version rejected.",
        ADDRESS + list(TLS_PQ_GROUPS),
    ),
    "ssh-groups": (
        "SSH · Post-quantum groups",
        GROUP_HELP + " Offered = advertised only. No offer = absent from the recorded server list.",
        ADDRESS + list(SSH_PQ_KEX),
    ),
    "p256": (
        "P-256 key exchange and signing keys",
        "TLS 1.2 and 1.3 test standalone P-256. Auto = negotiated on the first connection. "
        "Extra test = worked on request. This alone needs no change. The hybrid column combines P-256 and ML-KEM. See layers for actual use.",
        ADDRESS
        + [
            "P-256 exchange",
            "P-256 TLS 1.2",
            "P-256 TLS 1.3",
            "Server or host key",
            "CA key",
            "P-256 + ML-KEM",
        ],
    ),
    "validity": (
        "Certificate validity",
        "Server certificate dates are in UTC. Days left and renewal status refer to the scan time. "
        "These checks apply to the hostname and port, which may have several addresses.",
        SERVICE
        + [
            "Valid from",
            "Valid until",
            "Days left",
            "Date check",
            "Renewal",
            "Revocation",
            "Issuer",
        ],
    ),
    "revocation": (
        "Certificate revocation by method",
        "One server certificate per hostname and port. Published / sent shows whether the certificate lists a URL or the server sent a staple. "
        "Result reflects verification. A missing method is neutral. Times are UTC. See validity for the combined status.",
        SERVICE
        + [
            "Method",
            "Published / sent",
            "Result",
            "This update",
            "Next update",
            "Source / details",
        ],
    ),
    "cert": (
        "Certificate chain",
        "Verified = locally validated path. Sent = additional certificate supplied by the server. See validity for dates.",
        ADDRESS + ["Role", "Public key", "Evidence", "Certificate name"],
    ),
    "identity": (
        "Server identity",
        "The signature and verification describe the ordinary connection. A separate PQ signature test needs a working PQ exchange and compatible signature algorithms.",
        ADDRESS + ["Server signature", "Server verified", "PQ signature test"],
    ),
    "ssh": (
        "SSH host keys",
        "Verify fingerprints independently. A successful handshake does not establish user access.",
        ADDRESS + ["Host key", "Trust", "Fingerprint"],
    ),
    "tls": (
        "Web and TLS",
        "These hostname checks use Python’s TLS client. OpenSSL may negotiate a different connection. See validity for certificate dates.",
        SERVICE
        + [
            "Python TLS",
            "Cipher suite",
            "HTTP check",
            "TLS grade",
            "Worst finding",
            "Scan mode",
            "All grades",
            "testssl.sh exit",
        ],
    ),
    "findings": (
        "Errors and notes",
        "Baseline failures and warnings apply to the hostname and port. Address-specific errors include an IP. Use --raw-details for full diagnostics.",
        ADDRESS + ["Source", "Message"],
    ),
    "alerts": (
        "TLS alerts by test",
        "Each alert describes one type of handshake attempt. A failed signature test can coexist with a successful PQ exchange. Use probes for individual attempts.",
        ADDRESS + ["Test", "TLS alert", "Count", "Meaning"],
    ),
    "probes": (
        "Handshake attempts",
        "Automatic = no group forced. The protocol and key exchange columns show completed handshakes only.",
        ADDRESS
        + [
            "Requested test",
            "Outcome",
            "Protocol",
            "Negotiated key exchange",
            "Server signature",
            "Server verified",
        ],
    ),
}
TABLE_ALIASES = dict(
    ocsp="revocation",
    crl="revocation",
    stapling="revocation",
    http2="alpn",
    h2="alpn",
    chain="cert",
    expiry="validity",
    algorithms="groups",
    certificates="cert",
    exchange="pq",
    aktionen="actions",
    massnahmen="actions",
    maßnahmen="actions",
    kette="cert",
    zertifikate="cert",
    identitaet="identity",
    identität="identity",
    befunde="findings",
    hinweise="findings",
    tests="probes",
    versuche="probes",
    alle="all",
)


def selected_tables(args, parser):
    keys = []
    for block in args.tables:
        for value in block.lower().split(","):
            key = TABLE_ALIASES.get(value.strip(), value.strip())
            if key not in TABLE_CATALOG and key != "all":
                parser.error(f"Unknown table {key!r}. Use --list-tables to see available names.")
            if key not in keys:
                keys.append(key)
    if keys and args.details == "none":
        parser.error("--tables and --details none are mutually exclusive")
    args.tables = list(TABLE_CATALOG) if "all" in keys else keys
    if args.details is None:
        args.details = "all" if keys else "errors"


def _p256_cells(record, codes):
    """Separate the TLS versions, certificate keys and hybrid exchange."""
    default = record.get("default_probe") or {}
    chain = default.get("chain") or []
    complete = default.get("complete")
    labels = {
        "DEFAULT": "Auto",
        "CONFIRMED": "Extra test",
        "OFFERED": "Offered",
        "NOT_PROVEN": "Not seen",
    }
    exchange = labels.get(record.get("p256_kex"), "Unknown")
    if record["protocol"] == "SSH":
        server = labels.get(record.get("p256_hostkey"), "Unknown")
        issuer = v12 = v13 = "–"
    else:
        v12, v13 = (p256_version(record, key) for key in ("tls12", "tls13"))
        server = "Unknown"
        if "P256_LEAF" in codes:
            server = "Yes"
        elif complete and chain and chain[0].get("public_key") and not chain[0].get("read_error"):
            server = "None seen"
        if "P256_CA" in codes:
            issuer = "Verified path"
        elif "P256_CA_SENT" in codes:
            issuer = "Sent only"
        elif not complete or "CHAIN_LIMIT" in codes:
            issuer = "Unknown"
        else:
            issuer = "None seen"
    hybrid = "SecP256r1MLKEM768" if record["protocol"] == "TLS" else "mlkem768nistp256-sha256"
    return (
        exchange,
        v12,
        v13,
        server,
        issuer,
        ("Passed" if record.get("p256_hybrid") else group_result(record, hybrid)),
    )


def _probe_cells(record):
    for label, probe in probe_rows(record):
        if not probe:
            continue
        if not probe.get("complete"):
            yield label, report_short_error(probe.get("diagnostic", "")), "–", "–", "–", "–"
            continue
        yield (
            label,
            "Connected",
            protocol_used(probe, record["protocol"]),
            probe.get("group") or "–",
            probe.get("signature") or "–",
            "Verified" if probe.get("verified") else "Unverified",
        )


def _validity_cells(local, baseline, issues):
    if local.dns is False or local.tcp is False:
        return "–", "–", "–", "Skipped", "Skipped", "Skipped", "–"
    flags = {i["code"] for i in issues}
    days = local.days_left
    check = "Unknown"
    if days is not None and days < 0:
        check = "Expired"
    elif local.date_valid:
        check = "Valid"
    elif (
        local.date_valid is False and local.not_before not in (None, "-", "–") and days is not None
    ):
        check = "Not yet valid"
    renewal = "Unknown"
    if check == "Expired" or "EXPIRY" in flags:
        renewal = "Renew now"
    elif "RENEW_SOON" in flags:
        renewal = "Check schedule"
    elif check == "Valid" and days is not None:
        renewal = "No date warning"
    if "REVOKED" in flags:
        renewal = "Replace now"
    return (
        local.not_before or "–",
        local.not_after or "–",
        days if days is not None else "–",
        check,
        renewal,
        baseline.get("Revocation", "Unknown"),
        local.issuer or "–",
    )


def baseline_result(result):
    """Use the recorded outcome, including its original warning thresholds."""
    if result is None:
        return "–", "muted"
    if result.passed is None:
        return "Unknown", "unknown"
    return ("Passed", "good") if result.passed else ("Failed", "bad")


def _check(value):
    return {True: "Passed", False: "Failed", None: "Unknown"}[value]


def _network_cells(local, no_ping):
    if no_ping:
        ping = "Off"
    elif local.ping:
        ping = "Reply"
    elif no_ping is None or local.ping is None:
        ping = "Unknown"
    else:
        ping = "No reply"
    tcp = "Skipped" if local.dns is False else _check(local.tcp)
    trust = "Unknown"
    if local.dns is False or local.tcp is False:
        trust = "Skipped"
    elif local.verified:
        trust = "Verified"
    elif any("certificate verification failed" in e for e in local.errors):
        trust = "Failed"
    return local.cname, ping, _check(local.dns), tcp, trust


def _grading_cells(scan, grade, mode):
    if scan is None:
        status = {"off": "Off", "rating": "Skipped", "full": "Skipped"}.get(mode, "Unknown")
        return status, "–", mode or "Unknown", "–", "–"
    return (
        "Error" if scan.scan_error else grade,
        "None reported"
        if scan.worst_severity == "-" and not scan.scan_error
        else scan.worst_severity,
        scan.mode,
        ", ".join(scan.grades) or "–",
        scan.return_code if scan.return_code is not None else "–",
    )


def _baseline_messages(base, fields):
    """Include saved thresholds even when the scan stopped at DNS or TCP."""
    seen = set()
    for source, items in (("Baseline failure", base.failures), ("Baseline warning", base.warnings)):
        for message in items:
            text = plain_text(message)
            if text not in seen:
                yield source, text
                seen.add(text)
    for label, value in fields:
        if label in ("Diagnostic", "Note", "More findings"):
            if plain_text(value) not in seen:
                yield label, value
        elif label.split()[0] in KNOWN_SEVERITIES:
            yield label, value


def _signature_test(record, fields):
    if fields.get("PQ signature test"):
        return fields["PQ signature test"]
    attempt = record.get("pq_auth_probe")
    if attempt:
        if attempt.get("complete"):
            return "No PQ signature observed"
        return report_short_error(attempt.get("diagnostic", ""))
    if not record.get("successful_groups"):
        return "Skipped (no PQ exchange)"
    return "Not tested"


def detail_tables(services, results, pq_results, args):
    if args.details == "none":
        return []
    local = {(r.local.host, r.local.port): r for r in results}
    index = {(r["protocol"], r["host"], r["port"], r["address"]): r for r in pq_results}
    all_details = args.details == "all"
    names = args.tables or (
        list(TABLE_CATALOG)
        if all_details
        else [
            "actions",
            "routes",
            "layers",
            "baseline",
            "alpn",
            "pq",
            "p256",
            "validity",
            "revocation",
            "ssh",
            "alerts",
            "findings",
        ]
    )
    data = {k: [] for k in names}

    def append(k, *cells):
        if k in data:
            data[k].append([plain_text(v) for v in cells])

    actions = []
    for num, service in enumerate(services, 1):
        if not all_details and service["status"] == "OK":
            continue
        proto, host, port = service["protocol"], service["host"], service["port"]
        target = [host, f"{service['service_type']}:{port}"]
        base = local.get((host, port)) if proto == "TLS" else None
        details = {d["address"]: d for d in service["details"]}
        views = {ip: exchange_view(index[proto, host, port, ip], d) for ip, d in details.items()}
        for issue in service["issues"] if "actions" in data else ():
            if issue["tone"] == "info":
                continue
            tag = ISSUE_TAG[issue["tone"]]
            ip = issue["address"]
            record = index.get((proto, host, port, ip))
            info = views.get(ip, {})
            title = issue["title"]
            if issue["code"] == "NO_PQ" and info:
                title += " · " + info["pq_result"]
            advice = action_advice(issue, record, info)
            cells = (num, ip or "Host", *target, tag, title, *advice)
            actions.append(("X?!i".index(tag[0]), issue.get("rank", 99), cells))
        if base:
            b = dict(service["baseline"])
            loc = base.local
            if "alpn" in data:
                for ip, attempts in loc.web.items():
                    for cells in web_rows(attempts):
                        append("alpn", num, ip, *target, *cells)
            validity = _validity_cells(loc, b, service["issues"])
            grading = _grading_cells(base.testssl, service["grade"], args.tls_scan)
            network = _network_cells(loc, args.no_ping)
            _, expires, days, date_check, _, revocation, _ = validity
            append(
                "baseline",
                num,
                *target,
                *network,
                date_check,
                expires,
                days,
                revocation,
                *grading[:2],
                baseline_result(base)[0],
            )
            append(
                "names",
                num,
                *target,
                ", ".join(loc.addresses) or "–",
                loc.common_name,
                ", ".join(loc.sans) or "–",
            )
            append("validity", num, *target, *validity)
            if "revocation" in data and (
                not loc.revocation or loc.revocation.status != "OFF" or "revocation" in args.tables
            ):
                for cells in revocation_rows(loc.revocation):
                    append("revocation", num, *target, *cells)
            append(
                "tls",
                num,
                *target,
                base.local.tls_version,
                base.local.cipher,
                b.get("Web service", "–"),
                *grading,
            )
            for source, message in _baseline_messages(base, service["baseline"]):
                append("findings", num, "Host", *target, source, message)
        for d in service["details"]:
            ip = d["address"]
            who = [num, ip, *target]
            r = index[proto, host, port, ip]
            fields = dict(d["fields"])
            default = r.get("default_probe") or {}
            fallback = {"YES": "Yes", "NOT_PROVEN": "Not seen"}.get(r.get("fallback"), "Unknown")
            info = views[ip]
            if proto == "TLS" and "routes" in data:
                append(
                    "routes",
                    *who,
                    info["combined_works"],
                    info["combined_auto"],
                    info["combined_proof"],
                    *trial_summary(r),
                    classical_summary(r),
                )
            if "layers" in data:
                for row in layer_rows(r, info):
                    append("layers", *who, *row)
            if "alerts" in data:
                for row in alert_rows(r):
                    append("alerts", *who, *row)
            append(
                "pq",
                *who,
                d["group"],
                info["pq_result"],
                info["pq_trials"],
                ", ".join(r.get("successful_groups", [])) or "–",
                ", ".join(r.get("verified_groups", [])) or "–",
                fallback,
                info["pq_failures"],
            )
            key = "groups" if proto == "TLS" else "ssh-groups"
            if key in data:
                append(
                    key, *who, *(group_result(r, g) for g in TABLE_CATALOG[key][2][len(ADDRESS) :])
                )
            append("identity", *who, d["signature"], d["identity"][0], _signature_test(r, fields))
            if proto == "SSH":
                append(
                    "ssh",
                    *who,
                    d["signature"],
                    d["identity"][0],
                    default.get("fingerprint") or "–",
                )
            codes = {i["code"] for i in service["issues"] if i.get("address") == ip}
            if (
                "cert" in data
                and proto == "TLS"
                and (
                    all_details
                    or "cert" in args.tables
                    or codes & {"P256_CA", "P256_LEAF", "P256_CA_SENT", "IDENTITY", "CHAIN_LIMIT"}
                )
            ):
                certs = list(certificate_rows(r))
                for row in certs or [["–", "–", "Unknown", "No certificate available"]]:
                    append("cert", *who, *row)
            if (
                all_details
                or "p256" in args.tables
                or d["p256"][0] not in ("None seen", "Unknown")
                or "P256_UNKNOWN" in codes
            ):
                append("p256", *who, *_p256_cells(r, codes))
            for k in ("Diagnostic", "Path diagnostic", "Forced PQ tests"):
                if k in fields and (
                    k != "Forced PQ tests" or all_details or not r.get("successful_groups")
                ):
                    append("findings", *who, k, fields[k])
            if "probes" in data:
                for cells in _probe_cells(r):
                    append("probes", *who, *cells)
    for _, _, cells in sorted(actions, key=lambda item: item[:2]):
        append("actions", *cells)
    tables = []
    for key, rows in data.items():
        if rows or args.tables:
            title, intro, headers = TABLE_CATALOG[key]
            tables.append(dict(id=key, title=title, intro=intro, headers=headers, rows=rows))
    return tables
