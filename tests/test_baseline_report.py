"""General TLS checks share a hostname and port, even for multi-address services."""

import contextlib
import copy
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from checktls import assessment, baseline, cli, demo, options, tables
from checktls.model import Finding, LocalResult, TestsslResult


def records(report, name):
    view = next(t for t in report["tables"] if t["id"] == name)
    return [dict(zip(view["headers"], row)) for row in view["rows"]]


class BaselineReport(unittest.TestCase):
    def setUp(self):
        parser = options.build_parser()
        self.args = parser.parse_args(["--details", "all", "--tls-scan", "off"])
        tables.selected_tables(self.args, parser)
        self.base, self.probes, _ = demo.example_report(self.args)
        self.local = self.base[0].local

    def report(self, scan=None):
        result = baseline.evaluate_host(self.local, scan, self.args)
        return assessment.build_admin_report([result], [], self.args, [])

    def test_scopes_and_verdicts_are_independent(self):
        extra = copy.deepcopy(self.probes[0])
        extra["address"] = "2001:db8::f"
        self.local.addresses.append(extra["address"])
        report = assessment.build_admin_report(self.base, self.probes + [extra], self.args, [])
        summary = report["endpoints"]
        self.assertEqual(len(summary), 6)
        self.assertEqual(summary[0]["status"], "REVIEW")
        self.assertEqual([r["tls_baseline"] for r in summary], ["Passed"] * 4 + ["–"] * 2)
        rows = records(report, "baseline")
        self.assertEqual([r["Service:Port"] for r in rows], ["HTTPS:443", "POP3S:995", "HTTPS:443"])
        self.assertEqual(rows[0]["CNAME"], "edge.example")
        names = records(report, "names")[0]
        self.assertIn("2001:db8::f", names["Resolved IP addresses"])
        self.assertEqual(names["Common name"], "web.example")
        self.assertEqual(names["DNS names in certificate"], "web.example, www.example")

    def test_skipped_stages_and_reasons(self):
        self.args.tls_scan = "rating"
        for dns in [False, True]:
            with self.subTest(dns=dns):
                self.local = LocalResult("test.example", 443, dns=dns, errors=["Cannot connect"])
                report = self.report()
                row = records(report, "baseline")[0]
                self.assertEqual(row["DNS"], "Passed" if dns else "Failed")
                self.assertEqual(row["TCP"], "Failed" if dns else "Skipped")
                for key in ("Trust + name", "Date check", "Revocation", "TLS grade"):
                    self.assertEqual(row[key], "Skipped")
                self.assertEqual(row["TLS baseline"], "Failed")
                self.assertEqual(records(report, "findings")[0]["Message"], "Cannot connect")
                self.assertEqual(records(report, "validity")[0]["Date check"], "Skipped")

    def test_trust_failure_is_distinct_from_timeout(self):
        self.local.verified = False
        self.local.errors = ["TLS handshake failed: timeout"]
        self.assertEqual(records(self.report(), "baseline")[0]["Trust + name"], "Unknown")
        self.local.errors = ["certificate verification failed: hostname mismatch"]
        row = records(self.report(), "baseline")[0]
        self.assertEqual(row["Trust + name"], "Failed")
        self.assertEqual(row["Date check"], "Valid")

    def test_no_ping_reply_does_not_fail_a_service(self):
        self.local.ping = False
        row = records(self.report(), "baseline")[0]
        self.assertEqual(row["Ping"], "No reply")
        self.assertEqual(row["TLS grade"], "Off")
        self.assertEqual(row["TLS baseline"], "Passed")
        self.args.no_ping = True
        self.assertEqual(records(self.report(), "baseline")[0]["Ping"], "Off")

    def test_valid_now_can_still_fail_expiry_threshold(self):
        self.local.days_left = 6
        self.args.warn_days = 30
        report = self.report()
        row = records(report, "baseline")[0]
        self.assertEqual((row["Days left"], row["Date check"]), ("6", "Valid"))
        self.assertEqual(row["TLS baseline"], "Failed")
        self.assertIn("Threshold is 30 days", records(report, "findings")[0]["Message"])

    def test_grading_details_and_error(self):
        scan = TestsslResult("full", grades=["A", "C"], worst_grade="C", return_code=5)
        scan.findings = [Finding("check1", "HIGH", "Example", cve="CVE-EX", cwe="CWE-EX")]
        report = self.report(scan)
        row = records(report, "baseline")[0]
        self.assertEqual((row["TLS grade"], row["Worst finding"]), ("C", "HIGH"))
        self.assertEqual(row["TLS baseline"], "Failed")
        fields = records(report, "tls")[0]
        self.assertEqual((fields["All grades"], fields["testssl.sh exit"]), ("A, C", "5"))
        self.assertIn("Example CVE-EX CWE-EX", [r["Message"] for r in records(report, "findings")])
        scan.scan_error = "Interrupted"
        self.assertEqual(records(self.report(scan), "baseline")[0]["TLS grade"], "Error")

    def test_pq_only_has_no_baseline(self):
        report = assessment.build_admin_report([], self.probes, self.args, [])
        self.assertTrue(all(r["tls_baseline"] == "–" for r in report["endpoints"]))
        self.assertFalse({"baseline", "names"} & {t["id"] for t in report["tables"]})

    def test_saved_verdict_and_ping_setting(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            path = Path(tmp) / "original.json"
            cli.main(["--demo", "--no-ping", "--json", str(path), "--details", "none"])
            saved = json.loads(path.read_bytes())
            self.assertFalse(saved["scanner"]["ping_enabled"])
            saved["admin"].update(demo=False, exit_code=1)
            saved["results"][0].update(passed=False, failures=["Original threshold exceeded"])
            for version, ping in [("2.8.1", "Off"), ("2.8.0", "Unknown"), ("2.7.0", "Unknown")]:
                if version != "2.8.1":
                    saved["scanner"].pop("ping_enabled", None)
                saved["admin"]["version"] = version
                path.write_text(json.dumps(saved), encoding="utf-8")
                with (
                    patch("subprocess.run", side_effect=AssertionError()),
                    patch("socket.getaddrinfo", side_effect=AssertionError()),
                    patch("checktls.reports.print_security_report") as display,
                ):
                    code = cli.main(
                        ["--from-json", str(path), "--tables", "baseline,names,findings"]
                    )
                self.assertEqual(code, 1)
                report = display.call_args.args[0]
                row = records(report, "baseline")[0]
                self.assertEqual((row["Ping"], row["TLS baseline"]), (ping, "Failed"))
                self.assertEqual(
                    records(report, "findings")[0]["Message"], "Original threshold exceeded"
                )
