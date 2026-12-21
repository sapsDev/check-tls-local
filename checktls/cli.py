"""Validate input and coordinate independent baseline, handshake, and reporting stages."""

from __future__ import annotations

import os
import re
import ssl
import subprocess
import sys
from pathlib import Path

from .baseline import check_local, evaluate_host
from .demo import example_report
from .engine import provision_testssl, run_testssl, testssl_supports_rating_only
from .model import RevocationCache, ScanError
from .options import build_parser, load_hostnames, parse_services
from .preflight import print_readiness, readiness
from .probes import pq_command, pq_scan_endpoint, read_clients
from .reports import finish_reports, show_saved_report
from .runtime import configure_output, plain_text, tool_paths
from .tables import TABLE_CATALOG, selected_tables


def validate_options(parser, args):
    """Reject contradictory requests before starting processes or network I/O."""
    selected_tables(args, parser)
    if args.width is not None and not 60 <= args.width <= 320:
        parser.error("--width must be between 60 and 320")
    if args.warn_days < 0 or args.max_details < 1:
        parser.error("--warn-days must be at least 0 and --max-details must be positive")
    if not all(1 <= p <= 65535 for p in (args.port, args.ssh_port)):
        parser.error("ports must be between 1 and 65535")
    if min(args.timeout, args.scan_timeout, args.revocation_timeout, args.pqc_timeout) < 1:
        parser.error("timeouts must be positive")
    if not 1 <= args.revocation_max_download_mib <= 256:
        parser.error("--revocation-max-download-mib must be between 1 and 256")
    if args.no_http:
        if args.http_mode != "auto":
            parser.error("--no-http cannot be combined with --http-mode")
        args.http_mode = "no"
    if args.http2_policy != "report" and (
        args.pqc_only
        or args.http_mode == "no"
        or args.from_json
        or args.demo
        or args.prepare_testssl
    ):
        parser.error(
            "HTTP/2 policy needs live web checks. Use --services https or --http-mode yes."
        )
    if args.raw_details and args.details == "none":
        parser.error("--raw-details requires a detail view")
    if (args.require_ready or args.test_without_p256) and (
        args.demo or args.from_json or args.prepare_testssl or args.pqc == "off"
    ):
        parser.error(
            "--require-ready and --test-without-p256 require live algorithm checks or --check-tools"
        )
    if args.demo and args.check_tools:
        parser.error("use --demo and --check-tools separately")
    if (args.demo or args.check_tools) and (
        args.hostnames or args.file or args.ssh_host or args.prepare_testssl
    ):
        parser.error("omit targets and updates with --demo and --check-tools")
    if args.demo and (args.ssh_only or args.pqc == "off" or args.pqc_only):
        parser.error("--demo uses a fixed example with both TLS and SSH")
    if args.pqc == "off" and (args.ssh or args.ssh_only or args.ssh_host or args.pqc_only):
        parser.error("SSH and --pqc-only require algorithm checks")
    if args.prepare_testssl and (
        args.ssh_only or args.pqc_only or args.file or args.hostnames or args.ssh_host
    ):
        parser.error("use --prepare-testssl separately, without targets")
    if args.tls_scan is None:
        args.tls_scan = "rating" if args.testssl else "off"
    if args.tls_scan == "off" and args.keep_testssl_json:
        parser.error("--keep-testssl-json requires --tls-scan rating or full")
    if args.keep_testssl_json:
        args.keep_testssl_json = str(Path(args.keep_testssl_json).expanduser())
    if any(flag in args.pqc_ssh_user for flag in ("\n", "\r", "\x00")):
        parser.error("invalid SSH user")
    inputs = {
        Path(p).expanduser().resolve()
        for p in (
            args.pqc_known_hosts,
            args.pqc_ca_file,
            args.file,
            args.from_json,
            args.testssl,
            __file__,
            sys.argv[0],
        )
        if p
    }
    outputs = [Path(p).expanduser().resolve() for p in (args.html, args.json) if p]
    if len(set(outputs)) != len(outputs) or inputs.intersection(outputs):
        parser.error("use a separate file for each input and output")
    for path in outputs:
        if not path.parent.is_dir() or (path.exists() and not path.is_file()):
            parser.error(f"invalid output file {path}")


def build_targets(parser, args, services):
    """Build one ordered target per transport, hostname and port."""
    hosts = load_hostnames(args.hostnames, args.file)
    ssh_hosts = load_hostnames((hosts if args.ssh or args.ssh_only else []) + args.ssh_host, None)
    if not hosts and not ssh_hosts:
        parser.error("provide at least one target")
    for host in dict.fromkeys(hosts + ssh_hosts):
        if host.startswith("-") or re.search(r"[\s/\\@?#=%\x00-\x1f\x7f]", host):
            parser.error("enter a hostname or IP address without protocol, user, or port")
        if ":" in host:
            import ipaddress

            try:
                ipaddress.IPv6Address(host)
            except ValueError:
                parser.error("use bare IPv6 addresses and specify ports separately")
    targets = {}
    if services:
        for host in hosts:
            for port, label in services.items():
                protocol = "SSH" if label == "SSH" else "TLS"
                targets[protocol, host, port] = label
    else:
        if not args.ssh_only:
            for host in hosts:
                targets["TLS", host, args.port] = "TLS"
        for host in ssh_hosts:
            targets["SSH", host, args.ssh_port] = "SSH"
    return targets


def prepare_engine(parser, args):
    try:
        engine = provision_testssl(
            explicit_path=args.testssl,
            cache_dir=Path(args.testssl_cache_dir).expanduser(),
            repository=args.testssl_repository,
            branch=args.testssl_branch,
            update_policy=args.testssl_update,
            require_update=args.require_testssl_update,
        )
    except ScanError as exc:
        parser.error(str(exc))
    if args.prepare_testssl or args.progress:
        output = sys.stdout if args.prepare_testssl else sys.stderr
        state = "updated" if engine.updated else "current"
        print(f"testssl.sh ({state}) {engine.version} · {engine.path}", file=output)
        print(f"Branch {engine.branch} · commit {engine.commit[:12]}", file=output)
    if engine.update_warning:
        print(f"[testssl.sh] WARNING · {engine.update_warning}", file=sys.stderr)
    return engine


def baseline_checks(args, targets, engine):
    """Run the host and port checks once, independent of the address count."""
    results = []
    cache = RevocationCache()
    rating = bool(
        engine and args.tls_scan == "rating" and testssl_supports_rating_only(engine.path)
    )
    if args.progress and engine and args.tls_scan == "rating" and not rating:
        print("[testssl.sh] Rating-only unavailable. Using a full scan.", file=sys.stderr)
    for host, port in targets:
        label = args.service_types["TLS", host, port]
        mode = ("yes" if label == "HTTPS" else "no") if args.services else args.http_mode
        if args.progress:
            print(f"[local] {host} port {port}", file=sys.stderr)
        local = check_local(
            host,
            port,
            timeout=args.timeout,
            do_ping=not args.no_ping,
            skip_http=mode == "no",
            one_address=args.one_address,
            openssl=args.pqc_openssl,
            revocation_mode=args.revocation,
            revocation_timeout=args.revocation_timeout,
            revocation_cache=cache,
            revocation_max_download_bytes=args.revocation_max_download_mib * 1024 * 1024,
        )
        scan = None
        if engine and local.dns and local.tcp:
            if args.progress:
                print(f"[testssl.sh] {host} port {port}", file=sys.stderr)
            scan = run_testssl(
                host,
                port,
                testssl_path=engine.path,
                mode=args.tls_scan,
                timeout=args.scan_timeout,
                assume_http=mode == "yes" or (mode == "auto" and local.http_detected is True),
                one_address=args.one_address,
                keep_json_dir=Path(args.keep_testssl_json) if args.keep_testssl_json else None,
                rating_only_supported=rating,
            )
        results.append(evaluate_host(local, scan, args))
    return results


def inspect_clients(args, parser, tls, ssh):
    """Check only selected clients. This runs before provisioning, DNS and remote tests."""
    if args.http2_policy != "report" and not (tls and args.web_enabled):
        parser.error("HTTP/2 policy needs at least one HTTPS target")
    if args.test_without_p256 and not tls:
        parser.error("--test-without-p256 requires a TLS service")
    for selected, path in ((tls, args.pqc_ca_file), (ssh, args.pqc_known_hosts)):
        if selected and path and not (os.path.isfile(path) and os.access(path, os.R_OK)):
            parser.error(f"cannot read trust file {plain_text(path)}")
    if args.pqc == "off":
        # The certificate checks still require the external executable.
        args.client_versions = {}
        rc, out, _ = pq_command([args.pqc_openssl, "version"], args.pqc_timeout)
        if rc == 0 and out.strip():
            args.client_versions["TLS"] = out.strip().splitlines()[0]
        capabilities, clients = {}, []
    else:
        capabilities, clients = read_clients(args, tls, ssh)
    args.readiness, gaps = readiness(args, capabilities, tls, ssh)
    if args.check_tools:
        print_readiness(args, sys.stdout)
    elif args.progress or (gaps and args.require_ready):
        print_readiness(args, sys.stderr)
    if gaps and args.require_ready:
        parser.error("local checks incomplete · " + ", ".join(gaps) + " · no servers contacted")
    return capabilities, clients, gaps


def check_tools(args, parser, services):
    if services:
        tls = any(label != "SSH" for label in services.values())
        ssh = "SSH" in services.values()
    else:
        tls = not args.ssh_only
        ssh = args.pqc != "off"
    _, _, gaps = inspect_clients(args, parser, tls, ssh)
    if gaps:
        print("Local checks incomplete · " + ", ".join(gaps))
    else:
        print(
            "Local PQ exchange checks ready."
            if args.pqc != "off"
            else "Local baseline tools available."
        )
    return int(bool(gaps))


def run_checks(args, parser, services):
    args.service_types = build_targets(parser, args, services)
    tls = [(host, port) for proto, host, port in args.service_types if proto == "TLS"]
    has_ssh = any(protocol == "SSH" for protocol, _, _ in args.service_types)
    capabilities, clients, _ = inspect_clients(args, parser, bool(tls), has_ssh)
    baseline = [] if args.pqc_only else tls
    if not baseline:
        args.tls_scan = "off"
    engine = prepare_engine(parser, args) if args.tls_scan != "off" else None
    results = baseline_checks(args, baseline, engine)
    probes = []
    # Pin the algorithm and web checks to the same DNS snapshot, including --one-address.
    args.addresses = {(r.local.host, r.local.port): r.local.addresses for r in results}
    if args.pqc != "off":
        for protocol, host, port in args.service_types:
            probes.extend(pq_scan_endpoint(protocol, host, port, args, capabilities))
    if baseline:
        clients.insert(
            0,
            f"Baseline · Python {sys.version.split()[0]} · {ssl.OPENSSL_VERSION}",
        )
    return finish_reports(results, probes, args, clients, capabilities, engine)


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    services = parse_services(args, parser)
    if args.list_tables:
        if args.require_ready or args.test_without_p256:
            parser.error("--list-tables cannot run local or remote checks")
        print(
            "DETAIL TABLES · Select with --tables baseline,alpn,pq,groups,p256,cert,revocation or --tables all"
        )
        for key, (label, explanation, _) in TABLE_CATALOG.items():
            print(f"  {key:10}  {label} · {explanation}")
        return 0
    validate_options(parser, args)
    args.web_enabled = (
        not args.pqc_only
        and args.http_mode != "no"
        and (not services or "HTTPS" in services.values())
    )
    if args.from_json:
        return show_saved_report(args, parser)
    if args.demo:
        results, data, labels = example_report(args)
        args.service_types = {
            (r["protocol"], r["host"], r["port"]): r.get("service_type", r["protocol"])
            for r in sorted(data, key=lambda r: r["host"] != data[0]["host"])
        }
        finish_reports(results, data, args, labels, {}, None)
        return 0
    if args.prepare_testssl:
        prepare_engine(parser, args)
        return 0
    tool_paths(args)
    if args.check_tools:
        return check_tools(args, parser, services)
    return run_checks(args, parser, services)


def entrypoint():
    """Handle routine user and system errors without Python tracebacks."""
    configure_output()
    try:
        return main()
    except BrokenPipeError:
        return 1
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130
    except (OSError, UnicodeError, ValueError, ScanError, subprocess.TimeoutExpired) as exc:
        print("Error · " + plain_text(exc), file=sys.stderr)
        return 2
