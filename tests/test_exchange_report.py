"""Exercise the report using synthetic probe records. No network is required."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from checktls import assessment, cli, demo, options, probes, tables, terminal


def failed(code):
    return dict(complete=False, return_code=1, diagnostic=f"SSL alert number {code}")


def page(report, name):
    return next(t for t in report["tables"] if t["id"] == name)


def cells(report, name):
    view = page(report, name)
    return dict(zip(view["headers"], view["rows"][0]))


class TestExchangeReport(unittest.TestCase):
    def setUp(self):
        parser = options.build_parser()
        self.args = parser.parse_args(["--details", "all", "--no-color", "--width", "244"])
        tables.selected_tables(self.args, parser)
        self.base, self.rows, _ = demo.example_report(self.args)
        self.row = self.rows[2]
        self.row["pq_candidates"] = list(probes.TLS_PQ_GROUPS)
        self.row["forced_probes"] = {k: failed(40) for k in probes.TLS_PQ_GROUPS}

    def report(self):
        return assessment.build_admin_report(self.base[2:], [self.row], self.args, [])

    def test_all_six_attempts_are_counted(self):
        report = self.report()
        row = report["endpoints"][0]
        self.assertEqual(row["pq_result"], "Failed (40)")
        self.assertEqual(row["pq_trials"], "0/6")
        self.assertEqual(row["negotiated_protocol"], "TLS 1.3")
        self.assertEqual(row["auto_exchange"], "X25519")
        self.assertEqual(row["identity"], "Verified")
        self.assertEqual(cells(report, "pq")["Verified PQ groups"], "–")
        self.assertEqual(cells(report, "identity")["PQ signature test"], "Skipped (no PQ exchange)")
        self.assertEqual(
            [cells(report, "groups")[k] for k in probes.TLS_PQ_GROUPS], ["Alert 40"] * 6
        )
        self.assertEqual(len(page(report, "probes")["rows"]), 7)

    def test_version_failure_and_separate_p256_exchange(self):
        self.row["forced_probes"] = {k: failed(70) for k in probes.TLS_PQ_GROUPS}
        self.row["default_probe"]["protocol"] = "TLSv1.2"
        self.row.update(
            p256_kex="CONFIRMED",
            p256_probes={
                "tls12": dict(complete=True, group="P-256", protocol="TLSv1.2"),
                "tls13": failed(70),
            },
        )
        report = self.report()
        row = report["endpoints"][0]
        self.assertEqual((row["pq_result"], row["action"]), ("Failed (70)", "Check TLS 1.3"))
        self.assertEqual(row["p256_exchange"], "TLS 1.2")
        self.assertEqual(row["p256_keys"], "None seen")
        self.assertEqual(cells(report, "p256")["P-256 TLS 1.3"], "Alert 70")
        self.assertEqual(cells(report, "p256")["P-256 TLS 1.2"], "Passed")

    def test_mixed_alerts_do_not_claim_a_single_cause(self):
        self.row["forced_probes"]["MLKEM512"] = failed(70)
        pq = cells(self.report(), "pq")
        self.assertEqual(pq["PQ result"], "None worked")
        self.assertIn("5× Handshake failed (40)", pq["PQ test failures"])
        self.assertIn("1× Version rejected (70)", pq["PQ test failures"])

    def test_timeout_and_unavailable_are_distinct(self):
        self.row["forced_probes"]["MLKEM512"] = dict(
            complete=False, return_code=None, diagnostic="timeout"
        )
        self.assertEqual(cells(self.report(), "pq")["PQ result"], "Inconclusive")
        self.assertEqual(cells(self.report(), "groups")["MLKEM512"], "Timeout")
        self.row.update(pq_candidates=[], forced_probes={})
        report = self.report()
        self.assertEqual(cells(report, "groups")["MLKEM512"], "Unavailable")
        self.assertEqual(cells(report, "pq")["PQ result"], "Not tested")
        self.assertEqual(cells(report, "pq")["PQ tests passed"], "–")

    def test_automatic_and_additional_successes_are_independent(self):
        report = assessment.build_admin_report(self.base[:2], self.rows[:2], self.args, [])
        a, b = report["endpoints"]
        self.assertEqual((a["pq_result"], a["pq_trials"]), ("Automatic", "–"))
        self.assertEqual((b["pq_result"], b["pq_trials"]), ("Test only", "1/1"))
        self.assertEqual(a["p256_keys"], "Server+CA")
        self.assertEqual(a["p256_exchange"], "Not seen")
        self.assertEqual(a["address"], b["address"])
        self.assertEqual([r[3] for r in page(report, "groups")["rows"]], ["HTTPS:443", "POP3S:995"])

    def test_ssh_offer_is_not_a_success(self):
        self.row = self.rows[3]
        self.row.update(successful_groups=[], verified_groups=[], passed=False, default="CLASSICAL")
        self.row["default_probe"].update(
            group="curve25519-sha256", offered_kex=[probes.SSH_PQ_KEX[0]]
        )
        report = assessment.build_admin_report([], [self.row], self.args, [])
        self.assertEqual(cells(report, "pq")["PQ result"], "Offer only")
        self.assertEqual(cells(report, "ssh-groups")[probes.SSH_PQ_KEX[0]], "Offered")
        self.assertNotIn("groups", [t["id"] for t in report["tables"]])

    def test_validity_uses_historical_measurements(self):
        self.base[2].local.days_left = 6
        validity = cells(self.report(), "validity")
        self.assertEqual(
            (validity["Valid from"], validity["Valid until"]), ("2026-11-20", "2027-02-18")
        )
        self.assertEqual((validity["Days left"], validity["Renewal"]), ("6", "Renew now"))
        self.assertEqual(validity["Issuer"], "CN=Demo Issuer")
        self.base[2].local.days_left = -1
        self.base[2].local.date_valid = False
        self.assertEqual(cells(self.report(), "validity")["Date check"], "Expired")
        self.base[2].local.days_left = None
        self.base[2].local.not_after = "-"
        self.assertEqual(cells(self.report(), "validity")["Date check"], "Unknown")

    def test_270_report_redisplays_without_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "old.json"
            out = Path(tmp) / "review.html"
            with contextlib.redirect_stdout(io.StringIO()):
                cli.main(["--demo", "--json", str(path), "--details", "none"])
            saved = json.loads(path.read_bytes())
            saved["admin"]["version"] = "2.7.0"
            for row in saved["admin"]["endpoints"]:
                row.pop("pq_result")
            path.write_text(json.dumps(saved), encoding="utf-8")
            original = path.read_bytes()
            buf = io.StringIO()
            with (
                patch("subprocess.run", side_effect=AssertionError()),
                patch("socket.getaddrinfo", side_effect=AssertionError()),
                contextlib.redirect_stdout(buf),
            ):
                cli.main(
                    [
                        "--from-json",
                        str(path),
                        "--width",
                        "244",
                        "--details",
                        "all",
                        "--html",
                        str(out),
                    ]
                )
            self.assertEqual(original, path.read_bytes())
            for text in [buf.getvalue(), out.read_text(encoding="utf-8")]:
                for label in [
                    "Negotiated key exchange",
                    "PQ tests passed",
                    "Failed (40)",
                    "saved scan 2.7.0",
                    "Valid until",
                ]:
                    self.assertIn(label, text)
                self.assertNotIn("Unproven", text)
                self.assertNotIn("Default", text)

    def test_long_name_and_combined_keys_fit_on_one_line(self):
        self.row = self.rows[0]
        self.row["host"] = "a-long-name-for-a-server.example"
        self.row["default_probe"]["group"] = "X25519"
        self.row.update(
            default="CLASSICAL",
            p256_kex="CONFIRMED",
            successful_groups=[],
            verified_groups=[],
            passed=False,
            forced_probes={g: failed(40) for g in probes.TLS_PQ_GROUPS},
            p256_probes={k: dict(complete=True, group="P-256") for k in ("tls12", "tls13")},
        )
        self.base[0].local.host = self.row["host"]
        report = assessment.build_admin_report([self.base[0]], [self.row], self.args, [])
        for self.args.width in (200, 244, 320):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                terminal.print_security_report(report, self.base, [self.row], self.args)
            text = buf.getvalue()
            row = next(x for x in text.splitlines() if self.row["host"] in x)
            self.assertIn("Check X25519MLKEM768", row)
            self.assertIn("! Failed", row)
            self.assertIn("Without P-256", text)
            self.assertIn("0/6", text)
            self.assertEqual(report["endpoints"][0]["p256_keys"], "Server+CA")
            self.assertEqual(report["endpoints"][0]["p256_exchange"], "TLS 1.2/1.3")
            self.assertEqual(cells(report, "p256")["CA key"], "Verified path")
            self.assertEqual(cells(report, "p256")["Server or host key"], "Yes")
            self.assertLessEqual(max(map(len, text.splitlines())), self.args.width)
            self.assertIn("DETAIL TABLES", text)
