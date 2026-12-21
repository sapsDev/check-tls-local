"""Check policy, trust boundaries, method diagnostics and replay without issuer traffic."""

import contextlib
import io
import json
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from checktls import assessment, baseline, certificates, cli, demo, options, tables
from checktls.model import RevocationCache, RevocationResult


class PolicyTests(unittest.TestCase):
    def setUp(self):
        parser = options.build_parser()
        self.args = parser.parse_args(["--pqc", "off", "--tables", "ocsp,crl,stapling,actions"])
        tables.selected_tables(self.args, parser)
        self.assertEqual(self.args.tables, ["revocation", "actions"])
        results, _, _ = demo.example_report(self.args)
        self.local = results[0].local

    def report(self, result, mode):
        self.args.revocation = mode
        self.local.revocation = result
        evaluated = baseline.evaluate_host(self.local, None, self.args)
        return assessment.build_admin_report([evaluated], [], self.args, [])

    def test_absence_does_not_mask_unknown_or_fabricate_good(self):
        for state in ("NOT_PROVIDED", "UNKNOWN", "UNAVAILABLE", "GOOD", "REVOKED"):
            with self.subTest(state=state):
                values = [
                    RevocationResult("ABSENT"),
                    RevocationResult("NOT_PROVIDED"),
                    RevocationResult(state),
                ]
                result = certificates.combine_revocation_results(values)
                self.assertEqual(result.status, state)
                self.assertEqual(self.report(result, "soft")["exit_code"], int(state == "REVOKED"))
                self.assertEqual(self.report(result, "hard")["exit_code"], int(state != "GOOD"))

    def test_one_success_and_one_unusable_method(self):
        result = self.local.revocation
        result.checks["crl"] = [
            RevocationResult(
                status="UNAVAILABLE",
                available=True,
                uri="https://crl.example/list",
                details=["CRL expired"],
            )
        ]
        report = self.report(result, "hard")
        self.assertEqual(report["exit_code"], 0)
        self.assertEqual(report["endpoints"][0]["revocation"], "Good")
        self.assertEqual(report["endpoints"][0]["status"], "REVIEW")
        self.assertIn("CRL", report["services"][0]["issues"][0]["title"])
        self.args.strict = True
        self.assertEqual(self.report(result, "soft")["exit_code"], 1)

    def test_missing_issuer_retains_each_published_method(self):
        client = certificates.CertificateClient("openssl")
        with (
            patch.object(
                certificates.CertificateClient,
                "extract_ocsp_uris",
                return_value=["https://ocsp.example"],
            ),
            patch.object(certificates.CertificateClient, "extract_crl_uris", return_value=[]),
            patch.object(
                certificates.CertificateClient,
                "find_issuer_certificate",
                return_value=(None, ["No issuer"]),
            ),
            patch.object(certificates, "check_ocsp", side_effect=AssertionError),
        ):
            result = client.check_revocation(
                ["test"],
                timeout=2,
                max_download_bytes=128,
                cache=RevocationCache(),
                staple=("PRESENT", b"der", ""),
            )
        self.assertEqual(result.status, "UNAVAILABLE")
        self.assertIs(result.checks["stapling"][0].available, True)
        self.assertEqual(result.checks["ocsp"][0].uri, "https://ocsp.example")
        self.assertEqual(result.checks["crl"][0].status, "NOT_PROVIDED")

    def test_pinned_address_and_mismatched_leaf_prevent_issuer_requests(self):
        peer = "2001:db8::2"
        leaf = "-----BEGIN CERTIFICATE-----\nZm9v\n-----END CERTIFICATE-----"
        client = certificates.CertificateClient
        with (
            patch.object(baseline, "resolve_addresses", return_value=[peer]),
            patch.object(baseline, "resolve_cname", return_value="-"),
            patch.object(baseline, "tcp_check", return_value=True),
            patch.object(socket, "create_connection"),
            patch.object(baseline.ssl, "create_default_context") as ctx,
            patch.object(
                client, "fetch_peer", return_value=([leaf], ("ABSENT", None, ""))
            ) as fetch,
            patch.object(
                client,
                "parse_certificate",
                return_value=dict(
                    issuer="test",
                    common_name="web.example",
                    sans=[],
                    not_before="-",
                    not_after="-",
                    days_left=None,
                    not_before_dt=None,
                    not_after_dt=None,
                ),
            ),
            patch.object(client, "extract_ocsp_uris", return_value=["https://ocsp.example"]),
            patch.object(client, "extract_crl_uris", return_value=[]),
            patch.object(client, "find_issuer_certificate", side_effect=AssertionError),
        ):
            tls = ctx.return_value.wrap_socket.return_value.__enter__.return_value
            tls.getpeercert.return_value = b"different"
            tls.getpeername.return_value = (peer, 443)
            observed = baseline.check_local(
                "web.example",
                443,
                timeout=3,
                do_ping=False,
                skip_http=True,
                revocation_mode="soft",
                revocation_timeout=2,
                revocation_max_download_bytes=128,
                revocation_cache=RevocationCache(),
            )
        self.assertEqual(fetch.call_args.args, ("web.example", peer, 443))
        self.assertEqual(observed.revocation.status, "UNAVAILABLE")
        self.assertIn("different certificates", observed.revocation.checks["ocsp"][0].details[0])

    def test_replay_of_old_and_current_reports_never_reprobes(self):
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(socket, "getaddrinfo", side_effect=AssertionError),
            patch.object(subprocess, "run", side_effect=AssertionError),
        ):
            path = Path(directory) / "snapshot.json"
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["--demo", "--details", "none", "--json", str(path)]), 0)

            def replay():
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    self.assertEqual(
                        cli.main(
                            ["--from-json", str(path), "--tables", "revocation", "--width", "244"]
                        ),
                        0,
                    )
                return buf.getvalue()

            self.assertIn("https://ocsp.example/", replay())
            data = json.loads(path.read_text(encoding="utf-8"))
            data["admin"]["version"] = "2.10.0"
            for item in data["results"]:
                item["local"]["revocation"] = {
                    "status": "GOOD",
                    "sources": ["OCSP https://ocsp.example/"],
                    "details": [],
                }
            path.write_text(json.dumps(data), encoding="utf-8")
            old = replay()
            self.assertIn("No record", old)
            self.assertNotIn("https://ocsp.example/", old)
