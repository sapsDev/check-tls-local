"""Command-line option definitions and explicit service selection."""

from __future__ import annotations

import argparse
import re
from pathlib import Path

from . import SCRIPT_VERSION
from .engine import DEFAULT_TESTSSL_BRANCH, DEFAULT_TESTSSL_REPOSITORY, default_testssl_cache_dir
from .model import GRADE_ORDER


def load_hostnames(positional: list[str], filename: str | None) -> list[str]:
    hosts = list(positional)
    if filename:
        for line in Path(filename).read_text(encoding="utf-8-sig").splitlines():
            value = line.split("#", 1)[0].strip()
            if value:
                hosts.append(value)

    normalised: list[str] = []
    seen: set[str] = set()
    for value in hosts:
        host = value.strip().rstrip(".").lower()
        if host and host not in seen:
            seen.add(host)
            normalised.append(host)
    return normalised


def build_parser() -> argparse.ArgumentParser:
    class EndpointOption(argparse.Action):
        """Remember explicit options, even if their value matches a default."""

        def __call__(self, parser, namespace, values, option_string=None):
            setattr(namespace, self.dest, values)
            namespace.endpoint_option = option_string

    parser = argparse.ArgumentParser(
        usage="%(prog)s [options] [host ...]",
        description="Check direct TLS services and SSH. Try --demo or --check-tools offline.",
        epilog="Example  %(prog)s --pqc-only --services https,pop3s,ssh -f hosts --html report.html",
        add_help=False,
        allow_abbrev=False,
    )

    group = parser.add_argument_group("Start here")
    group.add_argument("-h", "--help", action="help", help="Show this help message and exit")
    group.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {SCRIPT_VERSION}",
        help="Show the version number and exit",
    )
    group.add_argument(
        "--demo", action="store_true", help="Show a sample report with fictional data offline"
    )
    group.add_argument(
        "--check-tools",
        action="store_true",
        help="Check both local clients offline. Use --services https or --services ssh to check only one protocol.",
    )
    group.add_argument(
        "--require-ready",
        action="store_true",
        help="Stop before network access with exit code 2 if selected clients lack TLS X25519MLKEM768 or an SSH exchange matching the policy.",
    )
    group.add_argument(
        "--list-tables", action="store_true", help="List table names and descriptions offline"
    )

    group = parser.add_argument_group("Targets and services")
    group.add_argument(
        "hostnames", nargs="*", help="Hostnames or IP addresses without a protocol or port"
    )
    group.add_argument("-f", "--file", help="Read one target per line. Comments start with #")
    group.add_argument(
        "--services",
        metavar="LIST",
        action="append",
        default=[],
        help="Check only the listed services on every host, e.g. https,https:8443,pop3s,ssh:2222. "
        "Defaults are https:443, pop3s:995, imaps:993, smtps:465, ldaps:636 and ssh:22. "
        "Use tls:PORT for other direct TLS services. Repeat as needed. No STARTTLS or login tests.",
    )
    group.add_argument(
        "-p",
        "--port",
        type=int,
        default=443,
        action=EndpointOption,
        help="Port for HTTPS or another TLS service (default 443)",
    )
    group.add_argument("--ssh", action="store_true", help="Also check SSH for all targets")
    group.add_argument("--ssh-only", action="store_true", help="Check SSH only")
    group.add_argument(
        "--ssh-host",
        action="append",
        default=[],
        help="Add an SSH target. Repeat for multiple hosts.",
    )
    group.add_argument(
        "--ssh-port", type=int, default=22, action=EndpointOption, help="SSH port (default 22)"
    )
    group.add_argument(
        "--one-address",
        action="store_true",
        help="Check only the first address for each host. By default, check all resolved addresses.",
    )

    group = parser.add_argument_group("Post-quantum key exchange and identity")
    group.add_argument(
        "--test-without-p256",
        action="store_true",
        help="Try TLS 1.3 without P-256 groups or signatures. Request PQ first, then a classical exchange if needed. Inspect each verified path.",
    )
    group.add_argument(
        "--pqc-only",
        action="store_true",
        help="Run only connection and cryptography checks. Skip testssl.sh and revocation requests.",
    )
    group.add_argument(
        "--pqc",
        choices=("off", "report", "require"),
        default="require",
        help="Require post-quantum key exchange (require), report results only (report), or skip these checks including P-256 (off)",
    )
    group.add_argument(
        "--pqc-policy",
        choices=("nist", "hybrid"),
        default="nist",
        help="nist requires ML-KEM. hybrid also accepts SNTRUP for SSH. These policies do not certify compliance.",
    )
    group.add_argument(
        "--pqc-timeout",
        type=int,
        default=8,
        help="Timeout per test connection in seconds (default 8)",
    )
    group.add_argument(
        "--pqc-openssl",
        default=None,
        help="OpenSSL executable for certificate and TLS checks. On macOS, the default favors Homebrew openssl@3.",
    )
    group.add_argument(
        "--pqc-ssh", default="ssh", help="OpenSSH client for these checks (default ssh from PATH)"
    )
    group.add_argument(
        "--pqc-known-hosts",
        help="Trusted known_hosts file for SSH. Without it, the server identity remains unverified.",
    )
    group.add_argument(
        "--pqc-ca-file", help="PEM file with trusted roots for the additional TLS checks"
    )
    group.add_argument(
        "--pqc-ssh-user",
        default="pqc-probe",
        help="Username for SSH checks without credentials (default pqc-probe)",
    )

    group = parser.add_argument_group("Reports and automation")
    group.add_argument(
        "--details",
        choices=("errors", "all", "none"),
        default=None,
        help="Show details for services that need attention (errors), all results (all), or just the overview (none)",
    )
    group.add_argument(
        "--tables",
        metavar="LIST",
        action="append",
        default=[],
        help="Show detail tables in the given order, such as baseline,alpn,pq,groups,p256,cert,revocation. Repeat as needed. Selected tables include all services by default.",
    )
    group.add_argument(
        "--sort",
        choices=("input", "attention"),
        default="input",
        help="Keep the input order (input) or show the most important findings first (attention)",
    )
    group.add_argument(
        "--strict",
        action="store_true",
        help="Also exit with code 1 if a service needs action, a planned change, or further checks",
    )
    group.add_argument(
        "--json",
        metavar="FILE",
        help="Save a machine-readable report with measurements and assessments",
    )
    group.add_argument(
        "--from-json",
        metavar="FILE",
        help=f"Review 2.6.x, 2.7.0, 2.8.x or {SCRIPT_VERSION} reports offline",
    )
    group.add_argument(
        "--html", metavar="FILE", help="Save a local HTML report with no external resources"
    )
    group.add_argument("--width", type=int, help="Terminal width in characters, from 60 to 320")
    group.add_argument(
        "--color",
        choices=("auto", "always", "never"),
        default="auto",
        help="Use color automatically, always, or never. The auto setting respects NO_COLOR.",
    )
    group.add_argument(
        "--no-color", dest="color", action="store_const", const="never", help="Disable color"
    )
    group.add_argument(
        "--palette",
        choices=("vivid", "light", "ansi"),
        default="vivid",
        help="Use vivid colors on dark backgrounds (vivid), colors for light backgrounds (light), or standard ANSI colors (ansi)",
    )
    group.add_argument(
        "--progress",
        action="store_true",
        help="Write progress for each host to standard error",
    )
    group.add_argument("--raw-details", action="store_true", help="Also show the raw measurements")
    group.add_argument(
        "--max-details",
        type=int,
        default=40,
        help="Maximum number of detailed findings per host (default 40)",
    )
    group.add_argument(
        "--detail-severity",
        choices=("LOW", "MEDIUM", "HIGH", "CRITICAL"),
        default="MEDIUM",
        help="Minimum severity for the findings list (default MEDIUM)",
    )

    group = parser.add_argument_group("Certificate and network checks")
    group.add_argument(
        "--timeout",
        type=int,
        default=5,
        help="Connection timeout for baseline checks in seconds (default 5)",
    )
    group.add_argument(
        "--warn-days",
        type=int,
        default=30,
        help="Fail the baseline check if the certificate has fewer than this many days left (default 30)",
    )
    group.add_argument("--no-ping", action="store_true", help="Skip the ping check")
    group.add_argument(
        "--http-mode",
        action=EndpointOption,
        choices=("auto", "yes", "no"),
        default="auto",
        help=(
            "Check ALPN and HTTP on each address. Detect web services (auto), label as HTTPS (yes), or skip web checks (no)."
        ),
    )
    group.add_argument(
        "--no-http",
        action="store_true",
        help="Short for --http-mode no",
    )
    web = group.add_mutually_exclusive_group()
    web.add_argument(
        "--require-http2",
        action="store_const",
        const="require",
        dest="http2_policy",
        default="report",
        help="Require a verified h2 connection with valid HTTP/2 SETTINGS on every tested web address.",
    )
    web.add_argument(
        "--forbid-http2",
        action="store_const",
        const="forbid",
        dest="http2_policy",
        help="Fail if a web address selects h2 or the check is inconclusive. Use to verify an intentional HTTP/2 shutdown.",
    )
    group.add_argument(
        "--revocation",
        choices=("off", "soft", "hard"),
        default="soft",
        help=(
            "Check stapled OCSP, direct OCSP and CRLs. soft flags incomplete evidence (default). "
            "hard requires at least one verified good result. A verified revocation always fails. "
            "off skips all three checks."
        ),
    )
    group.add_argument(
        "--revocation-timeout",
        type=int,
        default=10,
        help="Timeout per request to the issuer in seconds (default 10)",
    )
    group.add_argument(
        "--revocation-max-download-mib",
        type=int,
        default=32,
        help="Maximum size of each downloaded revocation list or certificate in MiB (default 32)",
    )

    group = parser.add_argument_group("Optional testssl.sh grading")
    group.add_argument(
        "--tls-scan",
        choices=("off", "rating", "full"),
        default=None,
        help="Use testssl.sh for grading (rating), run a full scan (full), or skip it (off, default). An explicit --testssl path enables rating.",
    )
    group.add_argument(
        "--min-grade",
        choices=tuple(GRADE_ORDER),
        default="A",
        help="Minimum grade for the baseline check (default A)",
    )
    group.add_argument(
        "--fail-severity",
        choices=("MEDIUM", "HIGH", "CRITICAL"),
        default="HIGH",
        help="Fail the baseline check for findings at or above this severity (default HIGH)",
    )
    group.add_argument(
        "--fail-on-scan-warning",
        action="store_true",
        help=("Fail the baseline check if testssl.sh reports a relevant warning"),
    )
    group.add_argument(
        "--scan-timeout",
        type=int,
        default=600,
        help="Timeout for testssl.sh per host in seconds (default 600)",
    )
    group.add_argument(
        "--keep-testssl-json",
        metavar="DIR",
        help="Keep the original testssl.sh report for each host",
    )
    group.add_argument(
        "--testssl",
        help="Use an installed testssl.sh without downloading it. Enables grading unless explicitly disabled.",
    )
    group.add_argument(
        "--prepare-testssl",
        action="store_true",
        help="Set up testssl.sh and show the active version",
    )
    group.add_argument(
        "--testssl-update",
        choices=("always", "daily", "never"),
        default="always",
        help="How often to check for testssl.sh updates (default always)",
    )
    group.add_argument(
        "--require-testssl-update",
        action="store_true",
        help="Stop if the testssl.sh update fails",
    )
    group.add_argument(
        "--testssl-branch",
        default=DEFAULT_TESTSSL_BRANCH,
        help="Git branch for testssl.sh (default 3.3dev)",
    )
    group.add_argument(
        "--testssl-cache-dir",
        default=str(default_testssl_cache_dir()),
        help="Local cache directory for testssl.sh",
    )
    group.add_argument(
        "--testssl-repository",
        default=DEFAULT_TESTSSL_REPOSITORY,
        help="Git repository to download and run testssl.sh from",
    )
    return parser


def parse_services(args, parser):
    """Return an ordered mapping of port to service label before any network I/O."""
    if not args.services:
        return {}
    conflicts = (
        "ssh",
        "ssh_only",
        "ssh_host",
        "no_http",
        "prepare_testssl",
        "demo",
        "list_tables",
        "from_json",
    )
    option = getattr(args, "endpoint_option", None) or next(
        ("--" + name.replace("_", "-") for name in conflicts if getattr(args, name)), None
    )
    if option:
        parser.error(f"--services cannot be combined with {option}")
    defaults = {
        "HTTPS": 443,
        "POP3S": 995,
        "IMAPS": 993,
        "SMTPS": 465,
        "LDAPS": 636,
        "SSH": 22,
        "TLS": None,
    }
    services = {}
    for group in args.services:
        for item in group.split(","):
            label, sep, value = item.strip().upper().partition(":")
            if label not in defaults:
                parser.error(
                    f"invalid --services entry {item!r}. Choose https, pop3s, imaps, smtps, ldaps, ssh or tls:PORT. STARTTLS is not supported."
                )
            if not sep and defaults[label] is None:
                parser.error("generic TLS needs a port, e.g. --services tls:8443")
            if sep and not re.fullmatch(r"[0-9]{1,5}", value):
                parser.error(
                    f"invalid port in --services entry {item!r}. Use a number from 1 to 65535."
                )
            port = int(value) if sep else defaults[label]
            if not 1 <= port <= 65535:
                parser.error(f"port out of range in --services entry {item!r}. Use 1 to 65535.")
            if port in services and services[port] != label:
                parser.error(f"--services assigns both {services[port]} and {label} to port {port}")
            services[port] = label
    if "SSH" in services.values() and args.pqc == "off":
        parser.error("SSH checks require --pqc report or --pqc require")
    return services
