"""Operator decisions must stay tied to one service, address and handshake."""

import contextlib
import io
import re
import tempfile
import unittest
from pathlib import Path

from checktls import assessment, demo, html_report, options, tables, terminal
from tests.test_p256free import verified_probe


def rows(report, table):
    page = next(t for t in report["tables"] if t["id"] == table)
    return [dict(zip(page["headers"], row)) for row in page["rows"]]


class Decisions(unittest.TestCase):
    def setUp(self):
        parser = options.build_parser()
        self.args = parser.parse_args(["--tables", "all", "--no-color", "--width", "244"])
        tables.selected_tables(self.args, parser)
        self.base, self.probes, _ = demo.example_report(self.args)
        self.signed, self.on_request, self.classical, self.ssh, _ = self.probes

    def report(self, *probes):
        return assessment.build_admin_report([], list(probes), self.args, [])

    def test_optional_support_is_informational_even_in_strict_mode(self):
        self.args.strict = True
        self.signed.update(default_probe=verified_probe(), p256_kex="CONFIRMED")
        self.signed["p256_probes"] = {"tls13": dict(verified_probe(), group="P-256")}
        report = self.report(self.signed)
        self.assertEqual(report["exit_code"], 0)
        self.assertEqual(report["endpoints"][0]["status"], "OK")
        self.assertEqual(rows(report, "p256")[0]["P-256 exchange"], "Extra test")
        self.assertEqual(rows(report, "actions"), [])
        self.assertEqual(rows(report, "routes")[0]["Both auto"], "Yes")

    def test_classical_free_and_pq_separately_cannot_establish_combined_goal(self):
        r = self.on_request
        r["forced_probes"]["X25519MLKEM768"] = self.signed["default_probe"]
        info = self.report(r)["endpoints"][0]
        self.assertEqual((info["pq_works"], info["pq_auto"]), ("Yes", "No"))
        self.assertEqual((info["free_works"], info["free_auto"]), ("Yes", "Yes"))
        self.assertEqual((info["combined_works"], info["combined_auto"]), ("Unknown", "No"))
        r["p256_free_probe"] = verified_probe()
        report = self.report(r)
        proof = rows(report, "routes")[0]
        self.assertEqual(proof["Both work"], "Yes")
        self.assertEqual(proof["Both auto"], "No")
        self.assertEqual(proof["Proof"], "PQ without P-256")

    def test_alternate_certificate_and_no_path(self):
        self.signed["p256_free_probe"] = verified_probe()
        report = self.report(self.signed)
        info = report["endpoints"][0]
        self.assertEqual((info["free_works"], info["free_auto"]), ("Yes", "No"))
        self.assertEqual(info["action"], "Check automatic selection")
        self.assertTrue(all("already worked" in a["What to do"] for a in rows(report, "actions")))
        self.signed["p256_free_probe"]["verified_path"] = {}
        self.assertEqual(self.report(self.signed)["endpoints"][0]["free_works"], "Unknown")

    def test_classical_alternate_only_establishes_one_goal(self):
        r = self.classical
        r["default_probe"] = dict(self.signed["default_probe"], group="X25519")
        r["classical_free_probe"] = dict(verified_probe(), group="X25519")
        r["p256_free_probe"] = dict(complete=False, return_code=1, diagnostic="alert number 40")
        report = self.report(r)
        info = report["endpoints"][0]
        self.assertEqual(info["free_works"], "Yes")
        self.assertEqual(info["free_auto"], "No")
        self.assertEqual(info["combined_works"], "Failed")
        self.assertEqual(rows(report, "routes")[0]["Classical without P-256"], "Yes · X25519")
        self.assertEqual(info["action"], "Check X25519MLKEM768")

    def test_no_trust_no_positive_evidence(self):
        self.signed.update(
            verified_groups=[], policy_identity_verified=False, pq_identity_verified=False
        )
        self.signed["default_probe"] = dict(verified_probe(), verified=False)
        info = self.report(self.signed)["endpoints"][0]
        self.assertEqual((info["pq_works"], info["pq_auto"]), ("Unverified", "Unverified"))
        self.assertEqual(info["free_works"], "Unknown")
        self.assertEqual(info["combined_works"], "Unknown")

    def test_local_capability_error_does_not_recommend_server_changes(self):
        r = self.classical
        r["pq_candidates"] = ["MLKEM768"]
        r["forced_probes"] = {
            "MLKEM768": dict(complete=False, return_code=1, diagnostic="alert number 40")
        }
        report = self.report(r)
        info = report["endpoints"][0]
        self.assertEqual(info["status"], "UNKNOWN")
        self.assertEqual(info["action"], "Check local OpenSSL")
        self.assertIn("--check-tools", rows(report, "actions")[0]["What to do"])
        self.assertNotEqual(info["pq_works"], "Failed")

    def test_alerts_keep_test_scope_and_guidance(self):
        r = self.classical
        r["default_probe"]["protocol"] = "TLSv1.2"
        r["forced_probes"] = {
            g: dict(complete=False, return_code=1, diagnostic="alert number 70")
            for g in ("X25519MLKEM768", "MLKEM1024")
        }
        self.signed["pq_auth_probe"] = dict(
            complete=False, return_code=1, diagnostic="alert number 40"
        )
        report = self.report(r, self.signed)
        alerts = rows(report, "alerts")
        self.assertEqual([a["Count"] for a in alerts], ["2", "1"])
        self.assertEqual([a["TLS alert"] for a in alerts], ["70", "40"])
        self.assertIn("signature", alerts[1]["Meaning"])
        self.assertEqual(report["endpoints"][1]["pq_works"], "Yes")
        action = rows(report, "actions")[0]
        self.assertIn("TLS 1.3", action["What to do"])
        self.assertEqual(action["IP address"], r["address"])
        self.assertEqual(action["Host"], r["host"])
        self.assertIn("X25519MLKEM768", action["How to verify"])
        self.assertEqual(report["endpoints"][0]["action"], "Check TLS 1.3")

    def test_ssh_never_claims_tls_path_verification(self):
        report = self.report(self.ssh)
        self.assertEqual(rows(report, "routes"), [])
        self.assertEqual(report["endpoints"][0]["free_works"], "–")
        self.assertEqual(report["endpoints"][0]["pq_auto"], "Yes")
        self.assertEqual([r["Layer"] for r in rows(report, "layers")], ["Key exchange", "Host key"])

    def test_grouped_headings_readiness_and_action_links(self):
        self.args.readiness = [dict(name="Client", status="INFO", detail="evil<script>", action="")]
        report = self.report(self.signed, self.classical)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.html"
            html_report.write_admin_html(path, report)
            html = path.read_text(encoding="utf-8")
        self.assertIn('colspan="2">Without P-256', html)
        self.assertIn('colspan="2">PQ exchange', html)
        self.assertIn("evil&lt;script&gt;", html)
        self.assertNotIn("<script>", html)
        match = re.search(r'href="#([^"]+)">Check X25519MLKEM768</a>', html)
        self.assertIsNotNone(match)
        self.assertIn(f'id="{match[1]}"', html)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            terminal.print_security_report(report, [], [], self.args)
        text = output.getvalue()
        self.assertLess(text.index("LOCAL CLIENT CHECKS"), text.index("LEGEND"))
        self.assertIn("Without P-256", text)
