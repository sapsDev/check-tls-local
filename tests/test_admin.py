"""No network. Verify operator decisions, secure output, CLI and compatibility."""

import contextlib
import copy
import io
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from checktls import (
    assessment,
    baseline,
    cli,
    demo,
    engine,
    html_report,
    legacy,
    options,
    tables,
    terminal,
)

path = Path(__file__).resolve().parents[1] / "check_tls_local.py"


class Reports(unittest.TestCase):
    def setUp(self):
        self.a = options.build_parser().parse_args(["--demo", "--no-color"])
        self.baseline, self.r, self.clients = demo.example_report(self.a)

    def report(self, r):
        return assessment.build_admin_report([], [r], self.a, [])

    def first(self, r):
        return self.report(r)["services"][0]

    def test_syntax(self):
        for module in [path, *(path.parent / "checktls").glob("*.py")]:
            with self.subTest(file=module.name):
                compile(module.read_bytes(), str(module), "exec")

    def test_demo_is_offline(self):
        with (
            patch.object(subprocess, "run", side_effect=AssertionError()),
            patch.object(socket, "getaddrinfo", side_effect=AssertionError()),
            patch.object(sys, "argv", ["check", "--demo"]),
        ):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(), 0)

    def test_identity_and_policy_are_separate(self):
        r = self.r[1]
        self.assertEqual(self.report(r)["exit_code"], 0)
        r["verified_groups"] = []
        r["policy_identity_verified"] = r["pq_identity_verified"] = False
        self.assertEqual(self.first(r)["identity"], "Verified")
        self.assertEqual(self.first(r)["status"], "ACTION")
        self.a.strict = True
        self.assertEqual(self.report(r)["exit_code"], 1)

    def test_mixed_addresses(self):
        a, b = self.r[1:3]
        b.update(host=a["host"], port=a["port"], address="2001:db8::12")
        rep = assessment.build_admin_report([], [a, b], self.a, [])
        self.assertEqual(len(rep["services"]), 1)
        s = rep["services"][0]
        self.assertEqual(s["possible"], "Partial")
        first, second = rep["endpoints"]
        self.assertEqual([first["number"], second["number"]], [1, 1])
        self.assertEqual((first["family_port"], second["family_port"]), ("IPv4:995", "IPv6:995"))
        self.assertEqual((first["possible"], second["possible"]), ("Yes", "Unproven"))
        self.assertEqual(
            (first["action"], second["action"]), ("Check preferences", "Check X25519MLKEM768")
        )
        self.assertNotEqual(first["pq_policy_met"], second["pq_policy_met"])
        self.assertFalse(s["pq_policy_met"])
        self.assertFalse(s["pq_policy_verified"])
        self.assertEqual(rep["exit_code"], 1)
        self.assertTrue(any(i["code"] == "MIXED" for i in s["issues"]))

    def test_per_address_status_and_shared_baseline(self):
        a = copy.deepcopy(self.r[0])
        b = copy.deepcopy(self.r[0])
        a["default_probe"]["chain"][0]["curve"] = "P-384"
        a["default_probe"]["chain"][1]["curve"] = "P-384"
        a["default_probe"]["signature"] = "ecdsa_secp384r1_sha384"
        b["address"] = "2001:db8::100"
        rep = assessment.build_admin_report(self.baseline[:1], [a, b], self.a, [])
        self.assertEqual([r["status"] for r in rep["endpoints"]], ["OK", "REVIEW"])
        self.baseline[0].local.revocation.status = "REVOKED"
        rep = assessment.build_admin_report(self.baseline[:1], [a, b], self.a, [])
        self.assertEqual([r["action"] for r in rep["endpoints"]], ["Replace certificate"] * 2)

    def test_baseline_only_with_multiple_dns_addresses(self):
        self.a.pqc = "off"
        self.baseline[0].local.web.clear()
        self.baseline[0].local.addresses.append("2001:db8::10")
        rep = assessment.build_admin_report(self.baseline[:1], [], self.a, [])
        self.assertEqual([r["family_port"] for r in rep["endpoints"]], ["IPv4:443", "IPv6:443"])
        self.assertTrue(
            all(r["address_scope"] == "dns" and r["possible"] == "Off" for r in rep["endpoints"])
        )
        self.a.one_address = True
        rep = assessment.build_admin_report(self.baseline[:1], [], self.a, [])
        self.assertEqual(len(rep["endpoints"]), 1)

    def test_unknown_address_is_never_labeled_ipv4(self):
        r = self.r[4]
        r.update(address="-", diagnostic="Name resolution failed")
        ep = self.report(r)["endpoints"][0]
        self.assertEqual(
            (ep["address"], ep["family_port"], ep["status"]), ("Unresolved", "?:22", "UNKNOWN")
        )

    def test_legacy_display_text(self):
        rep = json.loads(json.dumps(self.report(self.r[4])))
        service = rep["services"][0]
        service["status"] = "OFFEN"
        service["details"][0]["possible"] = ["Offen", "unknown"]
        service["issues"][0]["title"] = "Zeitlimit erreicht"
        rep["policy"] = "PQ-Vorgabe je geprüfter Adresse · ML-KEM erforderlich"
        rep["clients"] = ["Basisprüfung · Python 3.9"]
        legacy.translate_snapshot(rep)
        self.assertEqual(rep["policy"], "PQ policy per tested address · ML-KEM required")
        self.assertEqual(rep["clients"], ["Baseline · Python 3.9"])
        self.assertEqual(service["status"], "UNKNOWN")
        self.assertEqual(service["issues"][0]["title"], "Connection timed out")
        self.assertEqual(service["details"][0]["possible"][0], "Unknown")

    def test_report_only(self):
        self.a.pqc = "report"
        self.assertEqual(self.report(self.r[4])["exit_code"], 0)
        self.assertEqual(self.first(self.r[4])["status"], "UNKNOWN")
        self.a.strict = True
        self.assertEqual(self.report(self.r[4])["exit_code"], 1)

    def test_missing_tool_no_server_failure(self):
        r = self.r[2]
        r["pq_candidates"] = []
        r["forced_probes"] = {}
        s = self.first(r)
        self.assertEqual(s["status"], "UNKNOWN")
        self.assertEqual(s["possible"], "Unknown")
        self.assertIn("CLIENT", {i["code"] for i in s["issues"]})

    def test_ssh_offer_is_not_evidence(self):
        r = self.r[4]
        r["default_probe"].update(
            complete=True, verified=True, offered_kex=["mlkem768x25519-sha256"]
        )
        s = self.first(r)
        self.assertEqual(s["possible"], "Offered")
        self.assertFalse(s["pq_policy_met"])

    def test_no_inference_tls12_hash(self):
        r = self.r[1]
        r["default_probe"].update(protocol="TLSv1.2", signature="ecdsa_secp256r1_sha256")
        self.assertNotIn("P256_LEAF", {i["code"] for i in self.first(r)["issues"]})

    def test_unknown_path_never_clean(self):
        r = self.r[1]
        r["default_probe"]["verified_path"] = {}
        r["default"] = "ML-KEM"
        s = self.first(r)
        self.assertEqual(s["status"], "UNKNOWN")
        self.assertEqual(s["p256"], "Unknown")

    def test_separate_p256_ca_sent(self):
        r = self.r[1]
        r["default_probe"]["chain"] = copy.deepcopy(r["default_probe"]["chain"])
        r["default_probe"]["chain"][1]["curve"] = "P-256"
        codes = {i["code"] for i in self.first(r)["issues"]}
        self.assertIn("P256_CA_SENT", codes)
        self.assertNotIn("P256_CA", codes)
        self.assertNotIn("P256_LEAF", codes)

    def test_process_bad_baseline_without_pq(self):
        self.a.pqc = "off"
        local = self.baseline[0].local
        local.revocation.status = "REVOKED"
        one = baseline.evaluate_host(local, None, self.a)
        rep = assessment.build_admin_report([one], [], self.a, [])
        self.assertEqual(rep["exit_code"], 1)
        self.assertEqual(rep["services"][0]["status"], "ACTION")
        self.assertEqual(rep["services"][0]["possible"], "Off")

    def test_testssl_note_cannot_mask_finding(self):
        src = [
            dict(id="overall_grade", severity="OK", finding="A+"),
            dict(id="tls_example", severity="HIGH", finding="example"),
        ]
        t = engine.extract_testssl_result(src, mode="rating", return_code=0)
        one = baseline.evaluate_host(self.baseline[0].local, t, self.a)
        rep = assessment.build_admin_report([one], [self.r[0]], self.a, [])
        self.assertEqual(rep["exit_code"], 1)
        self.assertEqual(rep["services"][0]["grade"], "A+")
        self.assertIn("FINDING", {i["code"] for i in rep["services"][0]["issues"]})

    def test_ssh_wrong_key(self):
        r = self.r[4]
        r["diagnostic"] = "Host key verification failed."
        self.assertEqual(self.first(r)["identity"], "Failed")

    def test_escape_server_output(self):
        self.a.tables = ["cert"]
        r = self.r[0]
        r["default_probe"]["chain"][0]["subject"] = "CN=evil<script>X</script>\x1b[0m"
        report = self.report(r)
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "example.html"
            html_report.write_admin_html(dest, report)
            data = dest.read_text(encoding="utf-8")
            self.assertNotIn("<script", data.lower())
            self.assertIn("&lt;script&gt;", data)
            self.assertNotIn("\x1b", data)
            self.assertNotIn(" src=", data)
            self.assertNotIn(' href="http', data)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            terminal.print_security_report(report, [], [r], self.a)
        self.assertNotIn("\x1b", buf.getvalue())

    def test_widths_and_colors(self):
        report = assessment.build_admin_report(self.baseline, self.r, self.a, self.clients)
        for w in [60, 78, 80, 95, 100, 109, 114, 120, 126, 130, 148, 168, 210]:
            self.a.width = w
            for mode in ("always", "never"):
                self.a.color = mode
                stream = io.StringIO()
                with contextlib.redirect_stdout(stream):
                    terminal.print_security_report(report, self.baseline, self.r, self.a)
                raw = stream.getvalue()
                self.assertEqual("\x1b" in raw, mode == "always")
                plain = re.sub(r"\x1b\[[\d;]*m", "", raw)
                self.assertLessEqual(max(map(len, plain.splitlines())), w, w)
                self.assertLess(plain.index("LEGEND"), plain.index("OVERVIEW"))
                self.assertIn("NEXT STEPS", plain)

    def test_reject_output_collision(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "keep"
            dest.write_text("keep")
            result = subprocess.run(
                [sys.executable, str(path), "--demo", "--json", str(dest), "--html", str(dest)],
                capture_output=True,
            )
            self.assertEqual(result.returncode, 2)
            self.assertEqual(dest.read_text(encoding="utf-8"), "keep")

    def test_table_order_scope_and_alias(self):
        a = options.build_parser().parse_args(["--tables", "ssh,kette,pq", "--tables", "ssh"])
        tables.selected_tables(a, options.build_parser())
        rep = assessment.build_admin_report(self.baseline, self.r, a, [])
        self.assertEqual([t["id"] for t in rep["tables"]], ["ssh", "cert", "pq"])
        self.assertEqual(len(rep["tables"][0]["rows"]), 2)
        self.assertEqual(len(rep["tables"][1]["rows"]), 9)
        a.details = "errors"
        rep = assessment.build_admin_report(self.baseline, self.r, a, [])
        self.assertEqual(len(rep["tables"][0]["rows"]), 1)
        self.assertEqual(len(rep["services"]), 5)

    def test_all_tables_fit_and_links(self):
        self.a.tables = list(tables.TABLE_CATALOG)
        self.a.details = "all"
        rep = assessment.build_admin_report(self.baseline, self.r, self.a, [])
        self.assertEqual(len(rep["tables"]), 19)
        for page in rep["tables"]:
            self.assertTrue(page["rows"])
            for row in page["rows"]:
                self.assertEqual(len(row), len(page["headers"]))
        with tempfile.TemporaryDirectory() as directory:
            f = Path(directory) / "test.html"
            html_report.write_admin_html(f, rep)
            src = f.read_text(encoding="utf-8")
            self.assertEqual(src.count("<table "), 20)
            self.assertFalse(
                set(re.findall('href="#([^"]+)"', src)) - set(re.findall('id="([^"]+)"', src))
            )
        for n in (60, 80, 100, 147, 210):
            self.a.width = n
            stream = io.StringIO()
            with contextlib.redirect_stdout(stream):
                terminal.print_security_report(rep, self.baseline, self.r, self.a)
            self.assertLessEqual(max(map(len, stream.getvalue().splitlines())), n)

    def test_offline_table_selection_no_commands(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "demo.json"
            html = Path(directory) / "demo.html"
            with (
                patch.object(subprocess, "run", side_effect=AssertionError()),
                patch.object(socket, "getaddrinfo", side_effect=AssertionError()),
            ):
                with (
                    contextlib.redirect_stdout(io.StringIO()),
                    patch.object(
                        sys, "argv", ["tool", "--demo", "--details", "none", "--json", str(out)]
                    ),
                ):
                    self.assertEqual(cli.main(), 0)
                original = out.read_bytes()
                if os.name == "posix":
                    self.assertEqual(out.stat().st_mode & 0o777, 0o600)
                self.assertFalse(json.loads(original)["admin"]["tables"])
                buf = io.StringIO()
                with (
                    contextlib.redirect_stdout(buf),
                    patch.object(
                        sys,
                        "argv",
                        [
                            "tool",
                            "--from-json",
                            str(out),
                            "--tables",
                            "p256,ssh",
                            "--html",
                            str(html),
                        ],
                    ),
                ):
                    self.assertEqual(cli.main(), 0)
                self.assertEqual(html.read_text(encoding="utf-8").count("<table "), 3)
                self.assertNotIn("--tables cert", buf.getvalue())
                self.assertEqual(original, out.read_bytes())

    def test_no_pqc_available(self):
        self.a.pqc = "off"
        self.a.details = "all"
        rep = assessment.build_admin_report(self.baseline, [], self.a, [])
        self.assertEqual(
            [v["id"] for v in rep["tables"]],
            ["baseline", "alpn", "names", "validity", "revocation", "tls"],
        )
        self.assertNotIn("PQ policy", rep["policy"])

    def test_unsupported_table_fails_before_scan(self):
        with (
            patch.object(subprocess, "run", side_effect=AssertionError()),
            patch.object(sys, "argv", ["test", "--tables", "bad", "localhost"]),
        ):
            with (
                self.assertRaises(SystemExit) as exitcode,
                contextlib.redirect_stderr(io.StringIO()),
            ):
                cli.main()
        self.assertEqual(exitcode.exception.code, 2)

    def test_html_summary_only(self):
        self.a.details = "none"
        report = assessment.build_admin_report(self.baseline, self.r, self.a, [])
        with tempfile.TemporaryDirectory() as directory:
            f = Path(directory) / "test.html"
            html_report.write_admin_html(f, report)
            src = f.read_text(encoding="utf-8")
            self.assertEqual(src.count("<table "), 1)
            self.assertNotIn('href="#table-', src)


if __name__ == "__main__":
    unittest.main()
