"""Interpret individual TLS, certificate and SSH observations."""

from __future__ import annotations

import re

from .model import (
    REVOCATION_REVOKED,
    finding_sort_key,
    grade_meets_minimum,
    severity_at_least,
)
from .probes import pq_category, pq_is_p256_group, pq_is_signature, pq_is_transport_error
from .runtime import plain_text


def report_short_error(text):
    """Collapse repeated library-specific error strings without changing evidence."""
    text = " ".join(str(text or "").split())
    low = text.lower()
    if "timeout" in low or "timed out" in low:
        return "timeout"
    alert = re.search(r"alert(?: number)?\s+(\d+)", low)
    if alert:
        number = alert.group(1)
        return {
            "40": "handshake alert 40",
            "70": "protocol version alert 70",
            "71": "insufficient security alert 71",
            "80": "internal error alert 80",
        }.get(number, f"TLS alert {number}")
    for needle, label in [
        ("connection refused", "connection refused"),
        ("no route to host", "no route to host"),
        ("network is unreachable", "network unreachable"),
        ("no matching key exchange method", "no matching KEX"),
        ("no matching host key type", "no matching host key"),
        ("no shared", "no shared algorithm"),
        ("host key verification failed", "host key verification failed"),
        ("certificate verify failed", "certificate verification failed"),
        ("verify error", "certificate verification error"),
    ]:
        if needle in low:
            return label
    if "handshake failure" in low:
        return "handshake failure"
    if "protocol version" in low:
        return "protocol version error"
    if not text:
        return "handshake not completed"
    # Unknown diagnostics: retain readable evidence, remove volatile prefix.
    text = re.sub(r"\b[0-9A-Fa-f]{12,}:error:", "error:", text)
    return text[:140] + ("..." if len(text) > 140 else "")


def add_issue(issues, rank, tone, code, title, action, address=""):
    issues.append(
        dict(
            rank=rank,
            tone=tone,
            code=code,
            title=plain_text(title),
            action=plain_text(action),
            address=address if address != "-" else "",
        )
    )


def _scan_findings(scan, args, note):
    """Add the grade, findings and scanner failures independently."""
    rows = [["testssl.sh", f"Grade {scan.worst_grade} · worst finding {scan.worst_severity}"]]
    if scan.scan_error:
        rows.append(["Diagnostic", plain_text(scan.scan_error)])
        note(
            10,
            "unknown",
            "ENGINE",
            "Incomplete testssl.sh scan",
            "Check the local installation and timeout.",
        )
    elif not grade_meets_minimum(scan.worst_grade, args.min_grade):
        note(
            7,
            "bad",
            "GRADE",
            f"Grade {scan.worst_grade} below {args.min_grade}",
            "Review the reasons for the grade.",
        )

    findings = sorted(
        (
            item
            for item in scan.security_findings
            if severity_at_least(item.severity, args.detail_severity)
            or severity_at_least(item.severity, args.fail_severity)
        ),
        key=finding_sort_key,
    )
    if severity_at_least(scan.worst_severity, args.fail_severity):
        note(
            3,
            "bad",
            "FINDING",
            f"testssl.sh reported a {scan.worst_severity} finding",
            "Check the affected TLS setting in the details.",
        )
    elif findings:
        note(
            30,
            "warn",
            "FINDING_REVIEW",
            "Findings from testssl.sh",
            "Address the most severe findings first.",
        )
    if scan.scanner_warnings:
        tone = "unknown" if args.fail_on_scan_warning else "warn"
        note(31, tone, "ENGINE_WARN", "Some checks incomplete", "Review testssl.sh warnings.")

    summary = scan.grade_reasons + scan.grade_warnings
    rows.extend(["Note", plain_text(item)] for item in summary[: args.max_details])
    details = findings + scan.scanner_warnings
    for item in details[: args.max_details]:
        rows.append(
            [
                plain_text(f"{item.severity} {item.identifier}"),
                plain_text(f"{item.text} {item.cve} {item.cwe}"),
            ]
        )
    if max(len(summary), len(details)) > args.max_details:
        rows.append(["More findings", "See JSON or increase --max-details"])
    return rows


def baseline_report(result, args, issues):
    if not result:
        return []
    local, scan = result.local, result.testssl

    def note(*fields):
        add_issue(issues, *fields)

    if not local.dns:
        note(1, "unknown", "DNS", "Name resolution failed", "Check the DNS record and resolver.")
        return [["Name resolution", "failed"]]
    rows = [["Addresses", ", ".join(local.addresses) or "unknown"]]
    if local.cname != "-":
        rows.append(["Alias", local.cname])
    if not local.tcp:
        note(
            2,
            "unknown",
            "TCP",
            "Port unreachable",
            "Check the listener, firewall, and network path.",
        )
        return rows + [["TCP", f"Port {local.port} unreachable"]]
    if local.revocation.status == REVOCATION_REVOKED:
        note(
            0,
            "bad",
            "REVOKED",
            "Certificate revoked",
            "Replace the certificate immediately and investigate the cause.",
        )
    if not local.date_valid and local.not_after != "-":
        note(
            0,
            "bad",
            "VALIDITY",
            "Certificate outside its validity period",
            "Check the clock and validity dates. Replace the certificate if necessary.",
        )
    if not local.verified:
        if any("certificate verification failed" in e for e in local.errors):
            note(
                1,
                "bad",
                "CERT",
                "Certificate verification failed",
                "Check the hostname, certificate chain, and local trust anchors.",
            )
        else:
            note(
                2,
                "unknown",
                "BASE_HANDSHAKE",
                "Baseline connection failed",
                "Check the TLS service and Python client diagnostics.",
            )
    expires = local.not_after
    if local.days_left is not None:
        days = local.days_left
        unit = "day" if abs(days) == 1 else "days"
        expires += f" ({days} {unit})"
        title = (
            f"Certificate expires in {days} {unit}"
            if days
            else "Certificate expires within 24 hours"
        )
        if 0 <= days < args.warn_days:
            note(4, "bad", "EXPIRY", title, "Check certificate renewal and deployment.")
        elif args.warn_days <= days < 2 * args.warn_days:
            note(25, "warn", "RENEW_SOON", title, "Check the next scheduled renewal.")
    if local.not_after == "-" and local.verified:
        note(
            8,
            "unknown",
            "CERT_READ",
            "Could not read certificate",
            "Check OpenSSL and the certificate output.",
        )
    if args.revocation != "off" and local.revocation.status not in ("GOOD", "REVOKED"):
        note(
            27,
            "unknown" if args.revocation == "hard" else "warn",
            "REVOCATION",
            "Revocation status unknown",
            "Check the issuer response and access to the revocation list.",
        )
    rev = {"GOOD": "No revocation reported", "OFF": "Off", "REVOKED": "Revoked"}.get(
        local.revocation.status, "Unknown"
    )
    http = {None: "Not tested", True: "HTTP detected", False: "HTTP unconfirmed"}
    rows.extend(
        [
            ["Baseline", "Passed" if result.passed else "Failed"],
            ["Web service", http[local.http_detected]],
            ["Python TLS", f"{local.tls_version}  {local.cipher}"],
            ["Certificate expires", expires],
            ["Issuer", local.issuer],
            ["Revocation", rev],
        ]
    )
    if scan:
        rows.extend(_scan_findings(scan, args, note))
    rows.extend(["Diagnostic", plain_text(s)] for s in dict.fromkeys(local.errors))
    if not result.passed and not any(i["tone"] in ("bad", "unknown") for i in issues):
        note(
            8,
            "unknown",
            "BASE",
            "Baseline incomplete",
            "Review the baseline errors in the details.",
        )
    return rows


def describe_key(cert):
    algo = cert.get("public_key", "")
    if cert.get("curve"):
        return cert["curve"]
    if "rsa" in algo.lower():
        return "RSA " + str(cert.get("bits") or "?")
    return algo or "Unknown key"


def probe_rows(record):
    """Yield the same set of handshake attempts for all evidence tables."""
    labels = {
        "tls13": "P-256 TLS 1.3",
        "tls12": "P-256 TLS 1.2",
        "ssh_hostkey": "P-256 host key",
        "ssh_kex": "P-256 exchange",
    }
    yield "Automatic", record.get("default_probe")
    yield from record.get("forced_probes", {}).items()
    for key, probe in record.get("p256_probes", {}).items():
        yield labels.get(key, key), probe
    yield "Classical choice", record.get("classical_probe")
    yield "PQ signature", record.get("pq_auth_probe")
    trial = record.get("p256_free_probe")
    if trial and not trial.get("skipped"):
        yield "PQ without P-256", trial
    alternate = record.get("classical_free_probe")
    if alternate and not alternate.get("skipped"):
        yield "Classical without P-256", alternate


def _cert_role(cert, verified=False):
    labels = {
        "leaf": "Server",
        "intermediate": "Intermediate",
        "additional": "Additional",
        "root": "Root" if verified else "Possible root",
    }
    return labels.get(cert.get("role"), "Unknown")


def _cert_id(cert):
    # A fingerprint identifies a certificate. Older and synthetic reports may lack one.
    return cert.get("fingerprint") or (cert.get("role"), cert.get("subject"), cert.get("curve"))


def _certificate_inventory(record):
    """Separate the locally verified path from what the server supplied."""
    default = record.get("default_probe") or {}
    path = default.get("verified_path") or {}
    verified = path.get("chain", []) if path.get("status") == "verified" else []
    sent = {}
    leaf_p256 = False
    for _, probe in probe_rows(record):
        if not probe or not probe.get("complete"):
            continue
        chain = probe.get("chain") or []
        # TLS 1.3 binds this signature scheme to the leaf curve. TLS 1.2 does not.
        if (
            probe.get("protocol") == "TLSv1.3"
            and not (chain and chain[0].get("curve"))
            and (probe.get("signature") or "").lower() == "ecdsa_secp256r1_sha256"
        ):
            leaf_p256 = True
        for cert in chain:
            sent.setdefault(_cert_id(cert), cert)
        if chain and chain[0].get("curve") == "P-256":
            leaf_p256 = True
    if verified and verified[0].get("curve") == "P-256":
        leaf_p256 = True
    return verified, sent.values(), leaf_p256


def certificate_rows(record):
    verified, sent, _ = _certificate_inventory(record)
    seen = set()
    for label, certs in [("Verified", verified), ("Sent", sent)]:
        for cert in certs:
            key = _cert_id(cert)
            if key in seen:
                continue
            seen.add(key)
            yield [
                _cert_role(cert, label == "Verified"),
                describe_key(cert),
                label,
                cert.get("subject") or "Name unknown",
            ]


def cert_evidence(r, note, fields):
    """Show where P-256 occurs without inferring issuer keys from signature hashes."""
    default = r.get("default_probe") or {}
    path = default.get("verified_path") or {}
    verified, sent, leaf = _certificate_inventory(r)
    ca_path = any(c.get("is_ca") is True and c.get("curve") == "P-256" for c in verified[1:])
    ca_sent = any(
        c.get("role") != "leaf" and c.get("is_ca") is True and c.get("curve") == "P-256"
        for c in sent
    )
    scope = "locally verified" if verified else "server-supplied certificates only"
    if default.get("complete"):
        fields.append(
            [
                "Certificate path",
                scope
                + (
                    " · " + str(path.get("trust_source", ""))
                    if verified
                    else " · trust anchor unknown"
                ),
            ]
        )
    if path.get("diagnostic") and path.get("status") == "failed":
        fields.append(["Path diagnostic", plain_text(path["diagnostic"])])
    if verified:
        fields.append(["Local path", " → ".join(describe_key(c) for c in verified)])
    for c in sent:
        fields.append(
            [
                _cert_role(c) + " · sent",
                describe_key(c) + " · " + (c.get("subject") or "Name unknown"),
            ]
        )
    if verified and len(verified) > 1:
        fields.append(
            ["Trust anchor", describe_key(verified[-1]) + " · " + verified[-1].get("subject", "")]
        )
    if ca_path or ca_sent:
        note(
            5,
            "warn" if ca_path else "info",
            "P256_CA" if ca_path else "P256_CA_SENT",
            "P-256 CA key in the verified path"
            if ca_path
            else "P-256 issuer certificate sent by server",
            "Check the locally verified chain and your certificate authority requirements.",
        )
    if leaf:
        from .p256free import p256_free_status

        optional = p256_free_status(default)[0] == "Yes"
        note(
            6,
            "info" if optional else "warn",
            "P256_LEAF",
            "Alternate server key uses P-256" if optional else "Server uses a P-256 key",
            "Test alternate certificate selection before changing keys.",
        )
    incomplete = not verified or any(
        not c.get("public_key")
        or ("ecpublickey" in c.get("public_key", "").lower() and not c.get("curve"))
        for c in verified
    )
    if incomplete and default.get("complete"):
        note(
            28,
            "unknown",
            "CHAIN_LIMIT",
            "Certificate path only partially checked",
            "Check the Python cryptography package and local root certificates.",
        )
    return leaf, ca_path or ca_sent, incomplete


def _assess_identity(record, args, note, diagnostic):
    """Report server verification on the default connection only."""
    tls = record["protocol"] == "TLS"
    probe = record.get("default_probe") or {}
    if record["address"] == "-":
        note(1, "unknown", "DNS", "Name resolution failed", "Check the DNS record and resolver.")
    elif not probe.get("complete"):
        message = diagnostic.lower()
        if not tls and (
            "host key verification failed" in message or "identification has changed" in message
        ):
            note(
                0,
                "bad",
                "SSH_TRUST",
                "SSH host key verification failed",
                "Verify the fingerprint independently and compare it with known_hosts.",
            )
            return "Failed", "bad"
        if re.search(
            r"no such file|file not found|permission denied.*openssl|unknown option|unsupported option|winerror [23]\b",
            message,
        ):
            note(
                1,
                "unknown",
                "TOOL",
                "Test client unavailable",
                "Check the local client with --check-tools.",
            )
        elif re.search(
            r"connection refused|actively refused|errno=(?:111|61|146|10061)\b", message
        ):
            note(
                2,
                "unknown",
                "TCP",
                "Port unreachable",
                "Check the listener, firewall, and network path.",
            )
        elif "timeout" in message or "timed out" in message:
            note(
                2,
                "unknown",
                "TIMEOUT",
                "Connection timed out",
                "Check the network path and retry with a longer --pqc-timeout.",
            )
        else:
            note(
                2,
                "unknown",
                "DEFAULT",
                "Automatic handshake failed",
                "Check the service, port, and algorithms on both ends.",
            )
    elif probe.get("verified"):
        return "Verified", "good"
    elif not tls and not args.pqc_known_hosts:
        note(
            9,
            "unknown",
            "SSH_UNPINNED",
            "SSH identity unverified",
            "Retry with --pqc-known-hosts and a trusted known_hosts file.",
        )
        return "Unverified", "unknown"
    else:
        action = (
            "Check the hostname, chain, and root certificates trusted by this client."
            if tls
            else "Verify the host key independently and compare it with known_hosts."
        )
        note(1, "bad", "IDENTITY", "Server identity unverified", action)
        return "Failed", "bad"
    return "Unknown", "unknown"


def _inconclusive(probe):
    """A timeout or a local failure cannot disprove server support."""
    rejection = r"alert (?:number )?\d+|handshake failure|no matching|no shared|protocol version|unsupported protocol"
    return pq_is_transport_error(probe) or not re.search(
        rejection, probe.get("diagnostic", ""), re.I
    )


def _assess_exchange(r, note, required):
    """Separate confirmed exchanges from SSH offers and missing evidence."""
    tls = r["protocol"] == "TLS"
    d = r.get("default_probe") or {}
    done = bool(d.get("complete"))
    default = r["default"]
    forced = r.get("forced_probes", {})
    offer = d.get("offered_kex", [])
    client = r.get("pq_candidates", list(forced))
    good = r.get("successful_groups")
    policy_group = "X25519MLKEM768" if tls else "mlkem768x25519-sha256"
    if good:
        possible = ("Yes", "good")
        if not r["passed"]:
            note(
                13,
                "warn",
                "POLICY",
                "PQ confirmed, ML-KEM unconfirmed",
                "Enable and test ML-KEM. SNTRUP alone does not meet the selected policy.",
            )
        if not r.get("pq_identity_verified") and done and d.get("verified"):
            note(
                2,
                "bad",
                "PQ_TRUST",
                "Identity unverified on the PQ connection",
                "Check the certificate or host key for that specific connection.",
            )
        elif (
            r["passed"] and not r.get("policy_identity_verified") and r.get("pq_identity_verified")
        ):
            note(
                2,
                "bad",
                "POLICY_TRUST",
                "Identity verified only with another algorithm",
                "Verify identity again using the required algorithm.",
            )
        if default == "CLASSICAL":
            note(
                12,
                "warn",
                "DEFAULT_CLASSIC",
                "PQ worked on request, automatic exchange was classical",
                "Check group preferences on both ends. Aim for " + policy_group + ".",
            )
    elif any(pq_category(r["protocol"], name) in ("ML-KEM", "SNTRUP") for name in offer):
        possible = ("Offered", "unknown")
        note(
            11,
            "unknown",
            "OFFER",
            "Server advertises PQ, handshake unconfirmed",
            "Compare the offer with local capabilities using --check-tools, then retry.",
        )
    elif not done:
        possible = ("Unknown", "unknown")
    elif not client:
        possible = ("Unknown", "unknown")
        note(
            8,
            "unknown",
            "CLIENT",
            "Local client cannot test PQ",
            "Use --check-tools and "
            + ("--pqc-openssl" if tls else "--pqc-ssh")
            + " to select a suitable client.",
        )
    elif tls and "X25519MLKEM768" not in forced:
        possible = ("Unknown", "unknown")
        note(
            8,
            "unknown",
            "CLIENT_GROUP",
            "No X25519MLKEM768 trial recorded",
            "Run --check-tools --services https on the scanner. Select an OpenSSL client that lists X25519MLKEM768.",
        )
    elif not offer and (not forced or any(_inconclusive(p) for p in forced.values())):
        possible = ("Unknown", "unknown")
        note(
            11,
            "unknown",
            "INCONCLUSIVE",
            "Inconclusive PQ test",
            "Check timeouts, connectivity, and local support. Repeat the test.",
        )
    else:
        possible = ("Unproven", "warn")
        note(
            14,
            "bad" if required else "warn",
            "NO_PQ",
            "No PQ exchange confirmed",
            (
                "Check TLS 1.3 and the X25519MLKEM768 group on the TLS endpoint."
                if tls
                else "Check the OpenSSH version and KexAlgorithms for mlkem768x25519-sha256."
            ),
        )
    if default in ("ML-KEM", "SNTRUP"):
        standard = ("PQ", "good")
    elif default == "CLASSICAL":
        standard = ("Classical", "warn")
    else:
        standard = ("Unknown", "unknown")
        if done:
            note(
                15,
                "unknown",
                "DEFAULT_GROUP",
                "Unknown key exchange",
                "Check the raw test client output.",
            )
    return possible, standard


def _probe_diagnostics(diag, forced, fields):
    if diag:
        message = report_short_error(diag)
        fields.append(
            [
                "Diagnostic",
                {
                    "timeout": "Timeout",
                    "connection refused": "Connection refused",
                    "no route to host": "No route to host",
                    "network unreachable": "Network unreachable",
                    "host key verification failed": "SSH host key verification failed",
                    "certificate verification error": "Certificate unverified",
                }.get(message, plain_text(message)),
            ]
        )
    if forced:
        counts = {}
        for g, p in forced.items():
            if not p["complete"] or (p.get("group") or "").lower() != g.lower():
                reason = report_short_error(p.get("diagnostic", ""))
                counts[reason] = counts.get(reason, 0) + 1
        fields.append(
            [
                "Forced PQ tests",
                f"{len(forced) - sum(counts.values())}/{len(forced)} succeeded"
                + "".join(f" · {n}× {reason}" for reason, n in counts.items()),
            ]
        )


def _assess_p256(r, note, fields, issues):
    tls = r["protocol"] == "TLS"
    ip = r["address"]
    d = r.get("default_probe") or {}
    done = d.get("complete")
    kex, key = r.get("p256_kex", "UNKNOWN"), r.get("p256_hostkey", "UNKNOWN")
    names = {
        "DEFAULT": "on the automatic connection",
        "CONFIRMED": "confirmed in a separate test",
        "OFFERED": "advertised only",
        "NOT_PROVEN": "not observed",
        "UNKNOWN": "unknown",
    }
    fields.append(["P-256 · Key exchange", names[kex]])
    parts, severity = [], "info"
    if tls:
        leaf, issuer, incomplete = cert_evidence(r, note, fields)
        if issuer:
            parts.append("CA")
        if leaf:
            parts.append("Server")
        if kex in ("DEFAULT", "CONFIRMED"):
            trials = [d, *r.get("p256_probes", {}).values()]
            versions = list(
                dict.fromkeys(
                    p.get("protocol")
                    for p in trials
                    if p.get("complete") and pq_is_p256_group(p.get("group")) and p.get("protocol")
                )
            )
            if versions:
                fields.append(["P-256 · Confirmed with", ", ".join(versions)])
    else:
        incomplete = key == "UNKNOWN"
        fields.append(["P-256 · Host key", names[key]])
        if key in ("DEFAULT", "CONFIRMED", "OFFERED"):
            parts.append("Host" if key != "OFFERED" else "Host offer")
            note(
                6 if key != "OFFERED" else 17,
                "bad" if key != "OFFERED" else "warn",
                "P256_HOST",
                "P-256 host key " + names[key],
                "Deploy the new host key alongside the old one. Distribute its fingerprint before retiring the old key.",
            )
    if kex in ("DEFAULT", "CONFIRMED", "OFFERED"):
        parts.append({"DEFAULT": "Automatic", "CONFIRMED": "Option", "OFFERED": "Offered"}[kex])
        note(
            6 if kex == "DEFAULT" else 18,
            "warn" if kex == "DEFAULT" else "info",
            "P256_KEX",
            "Standalone P-256 key exchange " + names[kex],
            ("TLS groups" if tls else "KexAlgorithms")
            + (
                " need a preference review."
                if kex == "DEFAULT"
                else " allow a compatibility option. No change required solely for this result."
            ),
        )
    if (d.get("group") or "").lower() in ("secp256r1mlkem768", "mlkem768nistp256-sha256"):
        note(
            16,
            "warn",
            "P256_HYBRID",
            "Hybrid exchange includes P-256",
            "Check whether a hybrid using X25519 and ML-KEM is available on both ends.",
        )
    if r.get("p256_hybrid"):
        fields.append(
            ["P-256 · Hybrid", "Confirmed with ML-KEM. Standalone P-256 is assessed separately."]
        )
        if not parts:
            parts.append("Hybrid")
    if parts:
        severity = (
            "bad"
            if any(
                i["tone"] == "bad" and i["code"].startswith("P256") and i["address"] == ip
                for i in issues
            )
            else "warn"
        )
        if parts == ["Hybrid"] or parts in (["Option"], ["Offered"]):
            severity = "info"
        p256 = ("+".join(parts), severity)
    elif kex == "UNKNOWN" or incomplete:
        p256 = ("Unknown", "unknown")
    else:
        p256 = ("None seen", "info")
    if done and (kex == "UNKNOWN" or (not tls and key == "UNKNOWN")):
        note(
            26,
            "unknown",
            "P256_UNKNOWN",
            "Inconclusive P-256 test",
            "Check local group support and client diagnostics.",
        )
    fields.append(["P-256 · Result", p256[0]])
    return p256


def assess_address(r, args, issues):
    """Apply one policy to the probes at one IP address."""
    ip = r["address"]
    tls = r["protocol"] == "TLS"
    d = r.get("default_probe") or {}
    done = bool(d.get("complete"))
    good = r.get("successful_groups") or []
    group = d.get("group") if done else ""
    sig = d.get("signature") if done else ""
    diag = r.get("diagnostic") or d.get("diagnostic", "")

    def note(*fields):
        add_issue(issues, *fields, address=ip)

    identity = _assess_identity(r, args, note, diag)
    possible, standard = _assess_exchange(r, note, args.pqc == "require")
    fields = [
        ["Identity on automatic connection", identity[0]],
        [
            "Automatic connection",
            (d.get("protocol") or r["protocol"]) + " · " + (group or "unknown algorithm")
            if done
            else "Connection failed",
        ],
        ["Server signature", sig or "unknown"],
        ["Confirmed PQ", ", ".join(good) or possible[0]],
        ["PQ with verified identity", ", ".join(r.get("verified_groups", [])) or "not confirmed"],
        ["PQ policy", "met" if r["passed"] else "not confirmed"],
        ["Classical connection", "possible" if r.get("fallback") == "YES" else "not confirmed"],
    ]
    if not tls and d.get("fingerprint"):
        fields.append(["SSH fingerprint", d["fingerprint"]])
    if done and r.get("authentication") == "CLASSICAL_OBSERVED":
        fields.append(
            [
                "Server identity",
                "Classical signature observed. PQ protection can only apply to key exchange here.",
            ]
        )
    if (
        r.get("pq_auth_probe")
        and r["pq_auth_probe"].get("complete")
        and pq_is_signature(r["pq_auth_probe"].get("signature", ""))
    ):
        fields.append(
            [
                "PQ signature test",
                r["pq_auth_probe"]["signature"] + " · check the trust chain separately",
            ]
        )
    _probe_diagnostics(diag, r.get("forced_probes") or {}, fields)
    p256 = _assess_p256(r, note, fields, issues)
    restricted = r.get("p256_free_probe")
    if tls and restricted:
        from .p256free import p256_free_status

        answer, reason = p256_free_status(restricted)
        if (
            answer != "Yes"
            and not any(p256_free_status(probe)[0] == "Yes" for _, probe in probe_rows(r))
            and not any(
                i["address"] == ip
                and i["code"]
                in (
                    "NO_PQ",
                    "CLIENT_GROUP",
                    "CLIENT",
                    "TIMEOUT",
                    "INCONCLUSIVE",
                    "P256_LEAF",
                    "P256_CA",
                    "CHAIN_LIMIT",
                )
                for i in issues
            )
        ):
            note(
                20,
                "unknown" if answer in ("Unknown", "Not tested") else "warn",
                "FREE_TRIAL",
                "Restricted PQ trial · " + reason,
                "Check the local test options and trust path, then review certificate selection on this listener.",
            )
    return dict(
        address=ip,
        fields=fields,
        group=group or "–",
        signature=sig or "–",
        confirmed=good,
        possible=possible,
        standard=standard,
        identity=identity,
        p256=p256,
        meets_policy=bool(r["passed"]),
        meets_verified_policy=bool(r.get("policy_identity_verified")),
    )
