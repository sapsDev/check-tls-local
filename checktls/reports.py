"""Save and redisplay measurements without re-running or re-grading checks."""

from __future__ import annotations

import json
from pathlib import Path

from . import SCRIPT_VERSION
from .assessment import (
    STATUS_ORDER,
    build_admin_report,
    endpoint_rows,
    set_service_metadata,
)
from .html_report import write_admin_html
from .model import serialise_result
from .revocation import restore_revocation
from .runtime import plain_text, save_private_report
from .tables import detail_tables
from .terminal import print_security_report

REPLAY_VERSIONS = ("2.6.0", "2.6.1", "2.7.0", "2.8.0", "2.8.1", "2.9.0", "2.10.0", SCRIPT_VERSION)


def show_saved_report(args, parser):
    """Redisplay a saved snapshot. Never execute a saved tool path, contact a host or regrade."""
    from types import SimpleNamespace

    if (
        args.hostnames
        or args.file
        or args.ssh_host
        or args.ssh
        or args.ssh_only
        or args.demo
        or args.json
        or args.check_tools
        or args.pqc_only
        or args.prepare_testssl
        or args.strict
    ):
        parser.error("use --from-json only with display options and optionally --html")
    try:
        data = json.loads(Path(args.from_json).expanduser().read_text(encoding="utf-8-sig"))
        report = data["admin"]
        report["saved"] = True
        report.setdefault("readiness", [])
        if report["version"] not in REPLAY_VERSIONS or report["exit_code"] not in (0, 1):
            raise ValueError("invalid version or exit code")
        args.pqc_policy = data["pqc"]["policy"]
        args.strict = report["strict"]
        scanner = data.get("scanner", {})
        args.tls_scan = scanner.get("mode")
        # Older scans conflated a disabled ping and an unsuccessful attempt.
        ping_enabled = scanner.get("ping_enabled")
        args.no_ping = None if ping_enabled is None else not ping_enabled
        records = data["pqc"]["results"]
        originals = data["results"]
        legacy = report["version"] == "2.6.0"
        if legacy:
            from .legacy import translate_snapshot

            translate_snapshot(report)
        local = []
        for item in originals:
            local_result = item["local"]
            scan = item["testssl"]
            local.append(
                SimpleNamespace(
                    local=SimpleNamespace(
                        host=local_result["host"],
                        port=local_result["port"],
                        cname=local_result.get("cname", "-"),
                        ping=local_result.get("ping"),
                        dns=local_result.get("dns"),
                        tcp=local_result.get("tcp"),
                        verified=local_result.get("verified"),
                        common_name=local_result.get("common_name", "-"),
                        sans=local_result.get("sans", []),
                        errors=local_result.get("errors", []),
                        tls_version=local_result["tls_version"],
                        not_after=local_result["not_after"],
                        not_before=local_result.get("not_before", "–"),
                        date_valid=local_result.get("date_valid"),
                        days_left=local_result.get("days_left"),
                        issuer=local_result.get("issuer", "–"),
                        cipher=local_result.get("cipher", "–"),
                        addresses=local_result.get("addresses", []),
                        http_detected=local_result.get("http_detected"),
                        web=local_result.get("web", {}),
                        revocation=restore_revocation(local_result.get("revocation")),
                    ),
                    passed=item.get("passed"),
                    failures=item.get("failures", []),
                    warnings=item.get("warnings", []),
                    testssl=SimpleNamespace(
                        worst_severity=scan["worst_severity"],
                        scan_error=scan.get("scan_error"),
                        mode=scan.get("mode", "Unknown"),
                        return_code=scan.get("return_code"),
                        grades=scan.get("grades", []),
                    )
                    if scan
                    else None,
                )
            )
        if legacy:
            lookup = {(r.local.host, r.local.port): r.local for r in local}
            for service in report["services"]:
                baseline = (
                    lookup.get((service["host"], service["port"]))
                    if service["protocol"] == "TLS"
                    else None
                )
                set_service_metadata(
                    service, baseline, http_mode=data.get("scanner", {}).get("http_mode", "auto")
                )
        if args.sort == "attention":
            report["services"].sort(key=lambda s: STATUS_ORDER.index(s["status"]))
        report["endpoints"] = endpoint_rows(report["services"], records, local)
        report["tables"] = detail_tables(report["services"], local, records, args)
        report["policy"] = "Saved run · " + report["policy"]
        report["original_results"] = originals
        print_security_report(report, local, records, args)
        if args.html:
            write_admin_html(Path(args.html).expanduser(), report)
        return 0 if report["demo"] else int(report["exit_code"])
    except (KeyError, AttributeError, TypeError, IndexError, ValueError, RecursionError) as exc:
        parser.error(
            "Expected a complete JSON report from versions "
            + ", ".join(REPLAY_VERSIONS)
            + " · "
            + plain_text(exc)[:140]
        )


def finish_reports(results, pq_results, args, clients, capabilities, testssl_engine):
    report = build_admin_report(results, pq_results, args, clients)
    print_security_report(report, results, pq_results, args)
    if args.html:
        write_admin_html(Path(args.html).expanduser(), report)
    if args.json:
        payload = {
            "generated_at": report["generated_at"],
            "admin": report,
            "scanner": {
                "version": SCRIPT_VERSION,
                "demo": args.demo,
                "engine": "example"
                if args.demo
                else "testssl.sh"
                if testssl_engine
                else "local-only",
                "testssl_path": testssl_engine.path if testssl_engine else None,
                "testssl_source": testssl_engine.source if testssl_engine else None,
                "testssl_version": testssl_engine.version if testssl_engine else None,
                "testssl_commit": testssl_engine.commit if testssl_engine else None,
                "testssl_branch": testssl_engine.branch if testssl_engine else None,
                "testssl_repository": testssl_engine.repository if testssl_engine else None,
                "testssl_updated": testssl_engine.updated if testssl_engine else False,
                "testssl_update_warning": (
                    testssl_engine.update_warning if testssl_engine else None
                ),
                "testssl_update_policy": args.testssl_update,
                "mode": args.tls_scan,
                "ping_enabled": not args.no_ping if results else None,
                "test_without_p256": args.test_without_p256,
                "require_ready": args.require_ready,
                "min_grade": args.min_grade,
                "fail_severity": args.fail_severity,
                "fail_on_scan_warning": args.fail_on_scan_warning,
                "http2_policy": args.http2_policy,
                "http_mode": "by-service" if args.services else args.http_mode,
                "services": list(
                    dict.fromkeys(
                        f"{item['service_type']}:{item['port']}" for item in report["services"]
                    )
                ),
                "revocation_policy": args.revocation,
                "revocation_timeout": args.revocation_timeout,
                "revocation_max_download_mib": args.revocation_max_download_mib,
                "ca_revocation_network_access": bool(results)
                and not args.demo
                and args.revocation != "off",
                "phone_out": bool(results) and not args.demo and args.revocation != "off",
            },
            "results": [serialise_result(result) for result in results],
            "pqc": {
                "policy": args.pqc_policy,
                "mode": args.pqc,
                "client_capabilities": {k: sorted(v) for k, v in capabilities.items()},
                "results": pq_results,
            },
        }
        save_private_report(args.json, json.dumps(payload, indent=2, sort_keys=True) + "\n")

    return report["exit_code"]
