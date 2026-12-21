"""Verify real stapled, OCSP-only and CRL-only responses with a disposable issuer."""

import os
import subprocess
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import patch

from tests import test_loopback as local


class IssuerHandler(BaseHTTPRequestHandler):
    """Serve pre-signed responses and record which URLs the scanner actually contacted."""

    def log_message(self, *args):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.do_GET()

    def do_GET(self):
        self.server.requests.append((self.command, self.path))
        if self.path not in self.server.replies:
            self.send_error(404)
            return
        content_type, payload = self.server.replies[self.path]
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


@unittest.skipUnless(local.OPENSSL, "OpenSSL required for signed revocation fixtures")
class RevocationLoopback(local.Loopback):
    def setUp(self):
        super().setUp()
        help_text = subprocess.run(
            [local.OPENSSL, "s_server", "-help"], capture_output=True, text=True, timeout=5
        )
        if "-status_file" not in help_text.stdout + help_text.stderr:
            self.skipTest("OpenSSL s_server with -status_file required")
        self.ca = HTTPServer((local.HOST, 0), IssuerHandler)
        self.ca.requests, self.ca.replies = [], {}
        self.addCleanup(self.ca.server_close)
        worker = threading.Thread(target=self.ca.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        self.addCleanup(worker.join)
        self.addCleanup(self.ca.shutdown)
        self.base = f"http://{local.HOST}:{self.ca.server_port}"
        local.TLSTests.make_cert(self, "root", "P-384")
        local.TLSTests.make_cert(self, "issuer", "P-384", "root")
        local.TLSTests.make_cert(self, "leaf", "P-384", "issuer")

    def openssl(self, *args):
        local.command(local.OPENSSL, *args, cwd=self.dir)

    def issue(self, *, ocsp, crl):
        # CA Issuers is always present. Only OCSP and CRL URLs serve status data.
        aia = f"authorityInfoAccess=caIssuers;URI:{self.base}/issuer.crt"
        if ocsp:
            aia += f",OCSP;URI:{self.base}/ocsp"
        with (self.dir / "ext.cnf").open("a", encoding="ascii") as ext:
            ext.write(aia + "\n")
            if crl:
                ext.write(f"crlDistributionPoints=URI:{self.base}/issuer.crl\n")
        self.openssl(
            "x509",
            "-req",
            "-in",
            "leaf.csr",
            "-extfile",
            "ext.cnf",
            "-CA",
            "issuer.pem",
            "-CAkey",
            "issuer.key",
            "-set_serial",
            "1",
            "-days",
            "2",
            "-out",
            "leaf.pem",
        )
        if crl:
            (self.dir / "index").write_bytes(b"")
            (self.dir / "ca.cnf").write_text(
                "[ca]\ndefault_ca = local\n[local]\ndatabase = index\n"
                "certificate = issuer.pem\nprivate_key = issuer.key\n"
                "default_crl_days = 1\ndefault_md = sha256\n",
                encoding="ascii",
            )
            self.openssl("ca", "-config", "ca.cnf", "-gencrl", "-out", "issuer.crl")
            self.openssl("crl", "-in", "issuer.crl", "-outform", "DER", "-out", "list.der")
            self.ca.replies["/issuer.crl"] = (
                "application/pkix-crl",
                (self.dir / "list.der").read_bytes(),
            )
        if ocsp:
            self.sign_ocsp("direct.der", revoked=False)
            self.ca.replies["/ocsp"] = (
                "application/ocsp-response",
                (self.dir / "direct.der").read_bytes(),
            )

    def sign_ocsp(self, name, *, revoked):
        now = datetime.now(timezone.utc)
        expires = (now + timedelta(days=2)).strftime("%y%m%d%H%M%SZ")
        when = now.strftime("%y%m%d%H%M%SZ") if revoked else ""
        entry = f"{'R' if revoked else 'V'}\t{expires}\t{when}\t01\tunknown\t/CN=leaf\n"
        (self.dir / "index").write_bytes(entry.encode("ascii"))
        self.openssl(
            "ocsp",
            "-index",
            "index",
            "-rsigner",
            "issuer.pem",
            "-rkey",
            "issuer.key",
            "-CA",
            "issuer.pem",
            "-issuer",
            "issuer.pem",
            "-cert",
            "leaf.pem",
            "-no_nonce",
            "-resp_no_certs",
            "-respout",
            name,
            "-ndays",
            "1",
        )

    def run_check(
        self, *, ocsp=False, crl=False, staple=None, mode="hard", expected=0, trusted=True
    ):
        self.issue(ocsp=ocsp, crl=crl)
        if staple:
            self.sign_ocsp("staple.der", revoked=staple == "REVOKED")

        def server(port):
            return [
                local.OPENSSL,
                "s_server",
                "-quiet",
                "-www",
                "-accept",
                f"{local.HOST}:{port}",
                "-cert",
                "leaf.pem",
                "-key",
                "leaf.key",
                "-cert_chain",
                "issuer.pem",
                *(["-status_file", "staple.der"] if staple else []),
            ]

        env = {
            "SSL_CERT_FILE": str(self.dir / ("root.pem" if trusted else "not-trusted.pem")),
            "no_proxy": local.HOST,
            "NO_PROXY": local.HOST,
        }
        with patch.dict(os.environ, env), local.listener(self.dir, server) as port:
            text, page, report = self.scan_report(
                "--port",
                port,
                "--no-http",
                "--pqc",
                "off",
                "--no-ping",
                "--pqc-openssl",
                local.OPENSSL,
                "--warn-days",
                "0",
                "--revocation",
                mode,
                "--width",
                "244",
                "--tables",
                "revocation,validity",
            )
        result = report["results"][0]["local"]
        self.assertIs(result["verified"], trusted, text)
        self.assertEqual(report["admin"]["exit_code"], expected, text)
        if mode != "off":
            for method in ("OCSP stapling", "Direct OCSP", "CRL"):
                self.assertIn(method, text)
                self.assertIn(method, page)
        return result["revocation"]

    def test_ocsp_only_with_no_staple(self):
        result = self.run_check(ocsp=True)
        self.assertEqual(self.ca.requests, [("POST", "/ocsp")])
        self.assertEqual(result["status"], "GOOD")
        checks = result["checks"]
        self.assertEqual(checks["ocsp"][0]["status"], "GOOD")
        self.assertTrue(checks["ocsp"][0]["next_update"])
        self.assertEqual(checks["ocsp"][0]["uri"], self.base + "/ocsp")
        self.assertEqual(checks["crl"][0]["status"], "NOT_PROVIDED")
        self.assertEqual(checks["stapling"][0]["status"], "ABSENT")

    def test_crl_only_with_no_staple(self):
        result = self.run_check(crl=True)
        self.assertEqual(self.ca.requests, [("GET", "/issuer.crl")])
        self.assertEqual(result["status"], "GOOD")
        checks = result["checks"]
        self.assertEqual(checks["crl"][0]["status"], "GOOD")
        self.assertTrue(checks["crl"][0]["next_update"])
        self.assertEqual(checks["crl"][0]["uri"], self.base + "/issuer.crl")
        self.assertEqual(checks["ocsp"][0]["status"], "NOT_PROVIDED")
        self.assertEqual(checks["stapling"][0]["status"], "ABSENT")

    def test_valid_staple_does_not_require_a_published_responder(self):
        result = self.run_check(staple="GOOD")
        self.assertEqual(self.ca.requests, [])
        self.assertEqual(result["status"], "GOOD")
        self.assertEqual(result["checks"]["stapling"][0]["status"], "GOOD")
        self.assertIs(result["checks"]["stapling"][0]["available"], True)

    def test_revoked_staple_overrides_other_good_results(self):
        result = self.run_check(ocsp=True, crl=True, staple="REVOKED", expected=1)
        self.assertCountEqual(self.ca.requests, [("GET", "/issuer.crl"), ("POST", "/ocsp")])
        self.assertEqual(result["status"], "REVOKED")
        checks = result["checks"]
        self.assertEqual(checks["stapling"][0]["status"], "REVOKED")
        self.assertEqual(checks["ocsp"][0]["status"], "GOOD")
        self.assertEqual(checks["crl"][0]["status"], "GOOD")

    def test_off_does_not_query_issuer_or_evaluate_staple(self):
        result = self.run_check(ocsp=True, crl=True, staple="REVOKED", mode="off")
        self.assertEqual(self.ca.requests, [])
        self.assertEqual(result["status"], "OFF")

    def test_untrusted_certificate_never_triggers_issuer_traffic(self):
        result = self.run_check(ocsp=True, crl=True, trusted=False, expected=1)
        self.assertEqual(self.ca.requests, [])
        for method in ("ocsp", "crl"):
            self.assertIs(result["checks"][method][0]["available"], True)
            self.assertEqual(result["checks"][method][0]["status"], "NOT_CHECKED")
