"""Verify real issuer statements locally. No online responder or external trust store needed."""

import os
import shutil
import subprocess
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

from checktls import revocation_checks as checks
from checktls.certificates import CertificateClient
from checktls.model import RevocationCache
from checktls.runtime import default_openssl

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509 import ocsp
except ImportError:
    x509 = None

OPENSSL = shutil.which(default_openssl())
DAY = timedelta(days=1)


class StatusParser(unittest.TestCase):
    def test_windows_path_and_time_warnings(self):
        leaf = Path(r"C:\Temp Folder\leaf.pem")
        text = (
            f"{leaf}: good\n"
            "    This Update: Dec 10 01:00:00 2026 GMT\n"
            "    Next Update: Dec 13 01:00:00 2026 GMT\n"
        )
        with (
            patch.object(checks, "run_command") as run,
            patch.object(checks, "datetime", wraps=datetime) as clock,
        ):
            clock.now.return_value = datetime(2026, 12, 12, tzinfo=timezone.utc)
            for code, message, expected in (
                (0, "Response verify OK", "GOOD"),
                (0, "Response verify OK\nWARNING: Status times invalid.", "UNAVAILABLE"),
                (1, "Response verify OK", "UNAVAILABLE"),
                (0, "Response Verify Failure", "UNAVAILABLE"),
            ):
                with self.subTest(code=code, message=message):
                    run.return_value = subprocess.CompletedProcess([], code, text, message)
                    result = checks.check_ocsp(
                        "openssl", leaf, Path("issuer"), "http://ca.example", timeout=2
                    )
                    self.assertEqual(result.status, expected, result.details)

    def test_expired_crl_reporting_a_serial_is_inconclusive(self):
        leaf, ca, crl = Path("leaf"), Path("issuer"), Path("crl")
        cache = RevocationCache()
        uri = "https://ca.example/list"
        cache.put(uri, b"crl")
        diagnostics = (
            "error 12 at 0 depth lookup: CRL has expired\n"
            "error 23 at 0 depth lookup: certificate revoked\n"
        )
        with (
            patch.object(CertificateClient, "write_crl", return_value=True),
            patch.object(checks, "run_command") as run,
            patch.object(checks, "_freshness", return_value=""),
        ):
            run.side_effect = [
                subprocess.CompletedProcess([], 0, "", ""),
                subprocess.CompletedProcess([], 2, "", diagnostics),
            ]
            result = checks.check_crl(
                CertificateClient("openssl"),
                leaf,
                ca,
                crl,
                uri,
                timeout=2,
                max_download_bytes=2048,
                cache=cache,
            )
            self.assertEqual(result.status, "UNAVAILABLE")
            self.assertIn("expired", result.details[0])


@unittest.skipUnless(x509 and OPENSSL, "Optional cryptography package and OpenSSL required")
class SignedEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not subprocess.check_output([OPENSSL, "version"], timeout=5).startswith(b"OpenSSL"):
            raise unittest.SkipTest("OpenSSL required")
        work = tempfile.TemporaryDirectory()
        cls.addClassCleanup(work.cleanup)
        cls.folder = Path(work.name)
        cls.now = datetime.now(timezone.utc).replace(microsecond=0)
        cls.key = ec.generate_private_key(ec.SECP256R1())
        cls.delegate_key = ec.generate_private_key(ec.SECP256R1())

        def issue(serial, kind, key):
            def name(cn):
                return x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, cn)])

            builder = (
                x509.CertificateBuilder()
                .subject_name(name(kind))
                .issuer_name(name("issuer" if serial != 1 else "root"))
                .serial_number(serial)
                .not_valid_before(cls.now - 10 * DAY)
                .not_valid_after(cls.now + 30 * DAY)
                .public_key(key.public_key())
                .add_extension(
                    x509.BasicConstraints(ca=serial == 1, path_length=None), critical=True
                )
            )
            if kind == "responder":
                builder = builder.add_extension(
                    x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.OCSP_SIGNING]), critical=False
                )
            signer = cls.key if serial != 1 else ec.generate_private_key(ec.SECP256R1())
            return builder.sign(signer, hashes.SHA256())

        cls.ca = issue(1, "issuer", cls.key)
        cls.leaf = issue(2, "server", ec.generate_private_key(ec.SECP256R1()))
        cls.delegate = issue(3, "responder", cls.delegate_key)
        cls.issuer_path = cls.folder / "issuer.pem"
        cls.leaf_path = cls.folder / "test server.pem"
        for path, cert in ((cls.issuer_path, cls.ca), (cls.leaf_path, cls.leaf)):
            path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    def response(
        self, status="GOOD", *, start=-2, end=1, delegate=False, sha256=False, wrong_id=False
    ):
        revoked = status == "REVOKED"
        builder = (
            ocsp.OCSPResponseBuilder()
            .add_response(
                self.delegate if wrong_id else self.leaf,
                self.ca,
                hashes.SHA256() if sha256 else hashes.SHA1(),
                ocsp.OCSPCertStatus[status],
                self.now + start * DAY,
                self.now + end * DAY if end is not None else None,
                self.now - 5 * DAY if revoked else None,
                x509.ReasonFlags.key_compromise if revoked else None,
            )
            .responder_id(ocsp.OCSPResponderEncoding.HASH, self.delegate if delegate else self.ca)
        )
        if delegate:
            builder = builder.certificates([self.delegate])
        signed = builder.sign(self.delegate_key if delegate else self.key, hashes.SHA256())
        return signed.public_bytes(serialization.Encoding.DER)

    def staple(self, data):
        path = self.folder / "staple.der"
        path.write_bytes(data)
        return checks.check_ocsp(
            OPENSSL, self.leaf_path, self.issuer_path, "", timeout=4, response_path=path
        )

    def test_ocsp_signers_and_statuses(self):
        for status in ("GOOD", "REVOKED", "UNKNOWN"):
            for delegate in (False, True):
                with self.subTest(status=status, delegate=delegate):
                    result = self.staple(self.response(status, delegate=delegate))
                    self.assertEqual(result.status, status, result.details)
                    self.assertTrue(result.next_update and result.this_update)
                    if status == "REVOKED":
                        self.assertEqual(result.revocation_reason, "keyCompromise")
                        self.assertTrue(result.revocation_time)
        self.assertEqual(self.staple(self.response(sha256=True)).status, "GOOD")

    def test_ocsp_requires_current_matching_signed_status(self):
        for opts in ({"end": -1}, {"end": None}, {"wrong_id": True}, {"start": 1, "end": 2}):
            with self.subTest(options=opts):
                self.assertEqual(self.staple(self.response(**opts)).status, "UNAVAILABLE")
        self.assertEqual(self.staple(self.response(start=0, end=None)).status, "GOOD")
        bad = bytearray(self.response())
        bad[-1] ^= 1
        self.assertEqual(self.staple(bad).status, "UNAVAILABLE")

    def test_direct_ocsp_uses_the_same_rules(self):
        data = self.response(delegate=True)

        class Responder(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers["content-length"]))
                self.send_response(200)
                self.send_header("Content-Type", "application/ocsp-response")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        with HTTPServer(("127.0.0.1", 0), Responder) as server:
            worker = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
            worker.start()
            try:
                uri = f"http://127.0.0.1:{server.server_port}/ocsp"
                with patch.dict(os.environ, {"no_proxy": "127.0.0.1", "NO_PROXY": "127.0.0.1"}):
                    result = checks.check_ocsp(
                        OPENSSL, self.leaf_path, self.issuer_path, uri, timeout=4
                    )
                self.assertEqual(result.status, "GOOD", result.details)
                self.assertEqual(result.sources, [f"OCSP {uri}"])
            finally:
                server.shutdown()
                worker.join()

    def test_crl_scope_signature_and_dates(self):
        for serial, problem, expected in (
            (9, None, "GOOD"),
            (2, None, "REVOKED"),
            (2, "expired", "UNAVAILABLE"),
            (2, "wrong signer", "UNAVAILABLE"),
            (2, "CA only", "UNAVAILABLE"),
        ):
            with self.subTest(serial=serial, problem=problem):
                revoked = (
                    x509.RevokedCertificateBuilder()
                    .serial_number(serial)
                    .revocation_date(self.now - 3 * DAY)
                    .build()
                )
                crl = (
                    x509.CertificateRevocationListBuilder()
                    .issuer_name(self.ca.subject)
                    .last_update(self.now - 2 * DAY)
                    .next_update(self.now - DAY if problem == "expired" else self.now + DAY)
                    .add_revoked_certificate(revoked)
                )
                if problem == "CA only":
                    scope = x509.IssuingDistributionPoint(
                        full_name=None,
                        relative_name=None,
                        only_contains_user_certs=False,
                        only_contains_ca_certs=True,
                        only_some_reasons=None,
                        indirect_crl=False,
                        only_contains_attribute_certs=False,
                    )
                    crl = crl.add_extension(scope, critical=True)
                signer = self.delegate_key if problem == "wrong signer" else self.key
                crl = crl.sign(signer, hashes.SHA256())
                uri = "https://ca.example/list.crl"
                cache = RevocationCache()
                cache.put(uri, crl.public_bytes(serialization.Encoding.DER))
                result = checks.check_crl(
                    CertificateClient(OPENSSL),
                    self.leaf_path,
                    self.issuer_path,
                    self.folder / "list.pem",
                    uri,
                    timeout=4,
                    max_download_bytes=4096,
                    cache=cache,
                )
                self.assertEqual(result.status, expected, result.details)
                self.assertTrue(result.next_update and result.this_update)
