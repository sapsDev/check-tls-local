"""Explain local client capabilities before contacting any target."""

from __future__ import annotations

import shutil
import ssl
import sys
import textwrap

from .h2client import h2_version
from .probes import SSH_MLKEM_KEX, SSH_PQ_KEX, SSH_PQ_SIGS, TLS_PQ_GROUPS, TLS_PQ_SIGS
from .runtime import plain_text
from .web import alpn_available

TLS_REFERENCE = "X25519MLKEM768"
TLS_FIX = "Use --pqc-openssl with OpenSSL 3.5+ and the required groups enabled."
SSH_FIX = "Use --pqc-ssh with an OpenSSH client that lists the required exchange."


def _path_api():
    """This checks the optional API only. Trust depends on the actual peer and local roots."""
    try:
        from cryptography.x509 import verification

        return all(
            hasattr(verification, key) for key in ("PolicyBuilder", "Store", "VerificationError")
        )
    except (ImportError, OSError):
        return False


def _row(name, status, detail, action=""):
    return dict(name=name, status=status, detail=plain_text(detail), action=plain_text(action))


def _tls_exchange(caps):
    groups = caps.get("tls_groups", set())
    matches = [g for g in TLS_PQ_GROUPS if g.lower() in groups]
    if TLS_REFERENCE in matches:
        return _row("TLS PQ exchange", "READY", ", ".join(matches))
    reason = "Could not list TLS 1.3 groups." if not groups else f"{TLS_REFERENCE} missing."
    if matches:
        reason += " Other PQ groups available · " + ", ".join(matches)
    return _row("TLS PQ exchange", "LIMITED", reason, TLS_FIX)


def _tls_checks(args, caps):
    groups = caps.get("tls_groups", set())
    signatures = caps.get("tls_sigs", set())
    if groups:
        p256 = bool(groups.intersection({"secp256r1", "prime256v1", "p-256"}))
        yield _row(
            "TLS P-256",
            "READY" if p256 else "LIMITED",
            "Standalone P-256 listed."
            if p256
            else "Standalone P-256 absent from the TLS 1.3 list.",
            "" if p256 else "Check the client groups before interpreting failed P-256 tests.",
        )
    mldsa = [s for s in TLS_PQ_SIGS if s in signatures]
    yield _row(
        "TLS PQ signature",
        "READY" if mldsa else "LIMITED",
        ", ".join(mldsa)
        if mldsa
        else ("No ML-DSA listed." if signatures else "Could not list TLS signature algorithms."),
        "" if mldsa else "The optional ML-DSA test needs an enabled signature algorithm.",
    )
    if args.test_without_p256:
        from .p256free import allowed_groups, allowed_signatures

        available = bool(allowed_groups(groups) and allowed_signatures(signatures))
        yield _row(
            "TLS without P-256",
            "READY" if available else "LIMITED",
            "Local PQ groups and signatures allow a trial."
            if available
            else "No usable combination of PQ group and signature was listed.",
            "" if available else "Check the TLS groups and signature algorithms.",
        )
    path = _path_api()
    yield _row(
        "TLS trust path",
        "READY" if path else "LIMITED",
        "Independent path verification API available."
        if path
        else "Independent path checks unavailable.",
        "" if path else "Install cryptography 42+ for this Python interpreter.",
    )


def _ssh_exchange(args, caps):
    kex = caps.get("ssh_kex", set())
    required = SSH_MLKEM_KEX if args.pqc_policy == "nist" else SSH_PQ_KEX
    policy = "ML-KEM" if args.pqc_policy == "nist" else "ML-KEM or SNTRUP"
    matches = [s for s in required if s in kex]
    if matches:
        return _row("SSH PQ exchange", "READY", ", ".join(matches))
    reason = f"No {policy} exchange listed." if kex else "Could not list SSH key exchanges."
    return _row("SSH PQ exchange", "LIMITED", reason, SSH_FIX)


def _ssh_checks(args, caps):
    keys = caps.get("ssh_keys", set())
    signatures = [s for s in SSH_PQ_SIGS if s in keys]
    yield _row(
        "SSH PQ host key",
        "READY" if signatures else "LIMITED",
        ", ".join(signatures)
        if signatures
        else ("No recognized PQ host key listed." if keys else "Could not list SSH host keys."),
        "" if signatures else "The optional PQ host key test requires a compatible client.",
    )
    if args.pqc_known_hosts:
        yield _row(
            "SSH identity", "INFO", "Trust file readable. Host keys checked during the scan."
        )
    else:
        yield _row(
            "SSH identity",
            "LIMITED",
            "No trust file selected.",
            "Supply a trusted file with --pqc-known-hosts.",
        )


def readiness(args, caps, tls, ssh):
    """Return local observations and only the gaps relevant to --require-ready."""
    rows, gaps = [], []
    versions = getattr(args, "client_versions", {})
    if tls and not args.pqc_only:
        rows.append(
            _row(
                "Python TLS",
                "INFO",
                f"Python {sys.version.split()[0]} · {ssl.OPENSSL_VERSION} · baseline handshake",
            )
        )
        if getattr(args, "web_enabled", False):
            available = alpn_available()
            rows.append(
                _row(
                    "Python ALPN",
                    "READY" if available else "LIMITED",
                    "Offers h2 and http/1.1."
                    if available
                    else "This Python TLS client cannot offer ALPN.",
                    "" if available else "Use Python with ALPN support to test HTTP/2.",
                )
            )
            if available:
                backend = h2_version()
                rows.append(
                    _row(
                        "HTTP/2 check",
                        "READY",
                        f"SETTINGS and HEAD / with h2 {backend}."
                        if backend
                        else "Built-in SETTINGS check.",
                        ""
                        if backend
                        else "Install the Python h2 package (4.x) for an optional HEAD / request.",
                    )
                )
            elif args.http2_policy != "report":
                gaps.append("Python ALPN")
    for selected, protocol, name, path, flag in (
        (tls, "TLS", "OpenSSL CLI", args.pqc_openssl, "--pqc-openssl"),
        (ssh, "SSH", "SSH client", args.pqc_ssh, "--pqc-ssh"),
    ):
        if not selected:
            continue
        version = versions.get(protocol)
        if not version:
            rows.append(
                _row(
                    name,
                    "UNAVAILABLE",
                    f"{path} · version check failed.",
                    f"Check the executable path and permissions or set {flag}.",
                )
            )
            gaps.append(name)
            continue
        rows.append(_row(name, "INFO", f"{path} · {version}"))
        if args.pqc == "off":
            continue
        exchange = _tls_exchange(caps) if protocol == "TLS" else _ssh_exchange(args, caps)
        if exchange["status"] != "READY":
            gaps.append(f"TLS {TLS_REFERENCE}" if protocol == "TLS" else "SSH PQ exchange")
        rows.append(exchange)
        rows.extend(_tls_checks(args, caps) if protocol == "TLS" else _ssh_checks(args, caps))
    return rows, gaps


def print_readiness(args, stream):
    """Use plain text for local checks, including progress on standard error."""
    width = args.width or max(60, min(150, shutil.get_terminal_size((120, 24)).columns))
    scope = "No server connections" if args.check_tools else "Before server connections"
    print(f"LOCAL CLIENT CHECKS · {scope}", file=stream)
    for row in args.readiness:
        prefix = f"{row['status']:<11}  {row['name']:<18}  "
        wrap = textwrap.TextWrapper(
            width=width, subsequent_indent=" " * len(prefix), break_on_hyphens=False
        )
        print(wrap.fill(prefix + row["detail"]), file=stream)
        if row["action"]:
            print(wrap.fill(" " * len(prefix) + row["action"]), file=stream)
