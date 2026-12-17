"""Operator-facing checks that use only synthetic measurements."""

import unittest
from unittest.mock import patch

from checktls import assessment, demo, options, probes


class OperatorReports(unittest.TestCase):
    def setUp(self):
        self.args = options.build_parser().parse_args(["--demo", "--no-color"])
        self.base, self.records, _ = demo.example_report(self.args)

    def test_certificate_lifetime_uses_unambiguous_units(self):
        for days, title in [
            (0, "Certificate expires within 24 hours"),
            (1, "Certificate expires in 1 day"),
        ]:
            with self.subTest(days=days):
                self.base[0].local.days_left = days
                report = assessment.build_admin_report(self.base[:1], [], self.args, [])
                issue = report["services"][0]["issues"][0]
                self.assertEqual((issue["code"], issue["title"]), ("EXPIRY", title))

    def test_platform_errors_are_missing_evidence(self):
        failed = self.records[-1]
        for diagnostic, reason in [
            ("connect:errno=61", "TCP"),
            ("connect:errno=146", "TCP"),
            ("[WinError 2] missing program", "TOOL"),
            ("[WinError 10061] actively refused", "TCP"),
        ]:
            with self.subTest(diagnostic=diagnostic):
                failed["diagnostic"] = diagnostic
                report = assessment.build_admin_report([], [failed], self.args, [])
                service = report["services"][0]
                self.assertEqual(service["status"], "UNKNOWN")
                self.assertEqual(service["issues"][0]["code"], reason)

    def test_missing_executable_does_not_trigger_more_commands(self):
        self.args.pqc_openssl = "missing"
        with patch.object(probes, "pq_command", return_value=(None, "", "not found")) as run:
            caps, labels = probes.read_clients(self.args, True, False)
        self.assertEqual(run.call_count, 1)
        self.assertIn("unavailable", labels[0])
        self.assertEqual(caps, {"tls_sigs": set(), "tls_groups": set()})

    def test_certificate_from_separate_probe_is_still_visible(self):
        self.args.tables = ["cert"]
        self.args.details = "all"
        row = self.records[1]
        other = dict(row["default_probe"]["chain"][0], subject="CN=alternate", curve="P-256")
        row["forced_probes"]["X25519MLKEM768"]["chain"] = [other]
        report = assessment.build_admin_report([], [row], self.args, [])
        issues = report["services"][0]["issues"]
        self.assertIn("P256_LEAF", {issue["code"] for issue in issues})
        certs = report["tables"][0]["rows"]
        self.assertEqual(sum(cert[-1] == "CN=alternate" for cert in certs), 1)
        self.assertIn(["P-256", "Sent", "CN=alternate"], [cert[-3:] for cert in certs])
