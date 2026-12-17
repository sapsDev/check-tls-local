"""Select and populate detail tables without changing any assessment."""

from __future__ import annotations

from .evidence import certificate_rows, probe_rows, report_short_error
from .model import (
    KNOWN_SEVERITIES,
)
from .runtime import plain_text

ISSUE_TAG = {"bad": "X ACTION", "unknown": "? UNKNOWN", "warn": "! PLAN", "info": "i Info"}
TABLE_CATALOG = {
    "actions": (
        "Next steps",
        "Which action takes priority?",
        ["No.", "Priority", "Finding", "Next step"],
    ),
    "pq": (
        "Key exchange",
        "What worked on each address? Default shows the test client’s choice. Verified identity must come from the same PQ connection.",
        [
            "No.",
            "IP address",
            "Default",
            "Confirmed PQ",
            "With verified identity",
            "Classical possible",
        ],
    ),
    "p256": (
        "P-256 usage",
        "Where did we observe P-256? Hybrid also uses ML-KEM. Key exchange shows standalone P-256 only.",
        [
            "No.",
            "IP address",
            "Key exchange",
            "Server or host key",
            "Certificate authority",
            "Hybrid confirmed",
        ],
    ),
    "cert": (
        "Certificate chain",
        "Which key belongs to whom? Verified identifies a locally validated path. Sent alone does not establish trust.",
        ["No.", "IP address", "Role", "Key", "Evidence", "Certificate name"],
    ),
    "identity": (
        "Server identity",
        "Did the client verify the server? The signature identifies the server. Key exchange protects confidentiality.",
        ["No.", "IP address", "Server signature", "Default identity", "PQ signature test"],
    ),
    "ssh": (
        "SSH host keys",
        "Which key did the server present? Verify fingerprints independently. A handshake does not prove user access.",
        ["No.", "IP address", "Host key", "Trust", "Fingerprint"],
    ),
    "tls": (
        "Web and TLS",
        "How did the baseline checks perform? The grade and remaining certificate lifetime apply to the hostname and port.",
        ["No.", "Python TLS", "Grade", "Expires", "Left", "Revocation", "Worst finding"],
    ),
    "findings": (
        "Errors and notes",
        "What explains the assessment? Full diagnostics are available in the raw data.",
        ["No.", "IP address", "Source", "Message"],
    ),
    "probes": (
        "Handshake attempts",
        "How did each attempt end? A rejection or timeout alone cannot rule out support.",
        ["No.", "IP address", "Test", "Outcome", "Negotiated", "Identity"],
    ),
}
TABLE_ALIASES = dict(
    chain="cert",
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


def _p256_cells(record, fields, codes):
    """Describe key exchange, signing key, issuer and hybrid observations separately."""
    default = record.get("default_probe") or {}
    chain = default.get("chain") or []
    complete = default.get("complete")
    exchange = fields["P-256 · Key exchange"]
    if fields.get("P-256 · Confirmed with"):
        exchange += " · " + fields["P-256 · Confirmed with"]
    if record["protocol"] == "SSH":
        server = fields.get("P-256 · Host key", "Unknown")
        issuer = "–"
    else:
        server = "Unknown"
        if "P256_LEAF" in codes:
            server = "Yes"
        elif complete and chain and chain[0].get("public_key") and not chain[0].get("read_error"):
            server = "None seen"
        if "P256_CA" in codes:
            issuer = "In local path"
        elif "P256_CA_SENT" in codes:
            issuer = "Sent only"
        elif not complete or "CHAIN_LIMIT" in codes:
            issuer = "Unknown"
        else:
            issuer = "None seen"
    return exchange, server, issuer, "Yes" if record.get("p256_hybrid") else "–"


def _probe_cells(record):
    for label, probe in probe_rows(record):
        if not probe:
            continue
        if not probe.get("complete"):
            yield label, report_short_error(probe.get("diagnostic", "")), "–", "–"
            continue
        negotiated = probe.get("group") or "–"
        if label in ("PQ signature", "P-256 host key"):
            negotiated += " · " + (probe.get("signature") or "–")
        yield label, "Connected", negotiated, "Verified" if probe.get("verified") else "Unverified"


def detail_tables(services, results, pq_results, args):
    if args.details == "none":
        return []
    local = {(r.local.host, r.local.port): r for r in results}
    index = {(r["protocol"], r["host"], r["port"], r["address"]): r for r in pq_results}
    all_details = args.details == "all"
    names = args.tables or [
        k for k in TABLE_CATALOG if all_details or k not in ("identity", "probes")
    ]
    data = {k: [] for k in names}

    def append(k, *cells):
        if k in data:
            data[k].append([plain_text(v) for v in cells])

    actions = {}
    for num, service in enumerate(services, 1):
        if not all_details and service["status"] == "OK":
            continue
        proto, host, port = service["protocol"], service["host"], service["port"]
        base = local.get((host, port)) if proto == "TLS" else None
        for issue in service["issues"]:
            tag = ISSUE_TAG[issue["tone"]]
            title = issue["title"]
            if issue["address"] and len(service["details"]) > 1:
                title += " (" + issue["address"] + ")"
            item = (tag, title, issue["action"])
            actions.setdefault(item, []).append(str(num))
        if base:
            b = dict(service["baseline"])
            append(
                "tls",
                num,
                base.local.tls_version,
                service["grade"],
                base.local.not_after,
                service["life"],
                b.get("Revocation", "–"),
                base.testssl.worst_severity if base.testssl else "–",
            )
            for k, v in service["baseline"]:
                if k in ("Diagnostic", "Note", "More findings") or k.split()[0] in KNOWN_SEVERITIES:
                    append("findings", num, "Host", k, v)
        for d in service["details"]:
            ip = d["address"]
            r = index[proto, host, port, ip]
            fields = dict(d["fields"])
            default = r.get("default_probe") or {}
            fallback = {"YES": "Yes", "NOT_PROVEN": "Unproven"}.get(r.get("fallback"), "Unknown")
            append(
                "pq",
                num,
                ip,
                d["group"],
                fields["Confirmed PQ"],
                fields["PQ with verified identity"],
                fallback,
            )
            append(
                "identity",
                num,
                ip,
                d["signature"],
                d["identity"][0],
                fields.get(
                    "PQ signature test", "Unproven" if r.get("pq_auth_probe") else "Not tested"
                ),
            )
            if proto == "SSH":
                append(
                    "ssh",
                    num,
                    ip,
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
                    append("cert", num, ip, *row)
            if (
                all_details
                or "p256" in args.tables
                or d["p256"][0] not in ("None seen", "Unknown")
                or "P256_UNKNOWN" in codes
            ):
                append("p256", num, ip, *_p256_cells(r, fields, codes))
            for k in ("Diagnostic", "Path diagnostic", "Forced PQ tests"):
                if k in fields and (
                    k != "Forced PQ tests" or all_details or not r.get("successful_groups")
                ):
                    append("findings", num, ip, k, fields[k])
            if "probes" in data:
                for cells in _probe_cells(r):
                    append("probes", num, ip, *cells)
    for (tag, title, action), numbers in sorted(
        actions.items(), key=lambda e: "X?!i".index(e[0][0][0])
    ):
        append("actions", ", ".join(dict.fromkeys(numbers)), tag, title, action)
    tables = []
    for key, rows in data.items():
        if rows or args.tables:
            title, intro, headers = TABLE_CATALOG[key]
            tables.append(dict(id=key, title=title, intro=intro, headers=headers, rows=rows))
    return tables
