"""Check leaf-only extraction from local s_client traces, without a public CA."""

import subprocess
import unittest

from checktls import stapling
from tests import test_loopback as local


def vector(data, width=3):
    return len(data).to_bytes(width, "big") + data


def message(kind, body, tls=3):
    message_type = {"Certificate": 11, "CertificateStatus": 22, "ServerHelloDone": 14}[kind]
    raw = bytes([message_type]) + vector(body)
    header = f"<<< TLS 1.{tls}, Handshake [length {len(raw):04x}], {kind}"
    return header + "\n    " + raw.hex(" ") + "\n"


def certificate(extensions=b"", other_entries=b""):
    leaf = vector(b"leaf") + vector(extensions, 2)
    return message("Certificate", b"\0" + vector(leaf + other_entries))


NO_RESPONSE = "OCSP response: no response sent\n"
STAPLE = b"\x01" + vector(b"response")
EXTENSION = b"\0\x05" + vector(STAPLE, 2)


class StaplingTrace(local.Loopback):
    def extract(self, trace, output=""):
        path = self.dir / "handshake.txt"
        path.write_bytes(trace.encode("ascii"))
        return stapling.read_staple(path, output)

    def test_tls13_reads_only_the_leaf_extension(self):
        unrelated = b"\0\x12" + vector(EXTENSION, 2)
        issuer = vector(b"issuer") + vector(EXTENSION, 2)
        self.assertEqual(
            self.extract(certificate(unrelated + EXTENSION, issuer).replace("\n", "\r\n")),
            ("PRESENT", b"response", ""),
        )
        self.assertEqual(self.extract(certificate(unrelated, issuer), NO_RESPONSE)[0], "ABSENT")

    def test_tls12_status_must_follow_the_certificate(self):
        cert = message("Certificate", vector(vector(b"leaf")), 2)
        status = message("CertificateStatus", STAPLE, 2)
        done = message("ServerHelloDone", b"", 2)
        self.assertEqual(self.extract(cert + status + done), ("PRESENT", b"response", ""))
        self.assertEqual(self.extract(cert + done, NO_RESPONSE)[0], "ABSENT")
        self.assertEqual(self.extract(cert + done + status)[0], "UNAVAILABLE")
        self.assertEqual(self.extract(status)[0], "UNAVAILABLE")

    def test_reject_incomplete_or_ambiguous_evidence(self):
        for trace in (
            "",
            certificate(),
            certificate(EXTENSION * 2),
            certificate(EXTENSION[:-1]),
            certificate(EXTENSION)[:-3],
            certificate(EXTENSION).replace("<<<", ">>>"),
            certificate(EXTENSION).replace("Certificate", "CompressedCertificate"),
            certificate(b"\0\x05" + vector(b"\x01" + vector(b""), 2)),
            certificate(b"\0\x05" + vector(b"\x02" + vector(b"other"), 2)),
        ):
            with self.subTest(trace=trace):
                self.assertEqual(
                    self.extract(trace, "  Cert Status: good\n")[:2], ("UNAVAILABLE", None)
                )
        forged = "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n" + NO_RESPONSE
        self.assertEqual(self.extract(certificate(), forged)[0], "UNAVAILABLE")

    def test_trace_limits_and_missing_file(self):
        self.assertEqual(stapling.read_staple(self.dir / "missing", NO_RESPONSE)[0], "UNAVAILABLE")
        huge = certificate(EXTENSION) + " " * stapling._TRACE_LIMIT
        self.assertEqual(self.extract(huge)[0], "UNAVAILABLE")


@unittest.skipUnless(local.OPENSSL, "OpenSSL required")
class StaplingLoopback(local.Loopback):
    def test_original_response_bytes_or_explicit_absence(self):
        openssl = local.OPENSSL
        help_text = subprocess.run(
            [openssl, "s_server", "-help"], capture_output=True, text=True, timeout=5
        )
        options = help_text.stdout + help_text.stderr
        if not all(flag in options for flag in ("-status_file", "-tls1_2", "-tls1_3")):
            self.skipTest("OpenSSL s_server cannot serve a local OCSP response")
        local.TLSTests.make_cert(self, "root", "P-384")
        local.TLSTests.make_cert(self, "leaf", "P-384", "root")
        # An empty index gives a signed 'unknown' for this certificate. Presence
        # must never be interpreted as the OCSP responder reporting 'good'.
        (self.dir / "index").write_bytes(b"")
        local.command(
            openssl,
            "ocsp",
            "-index",
            "index",
            "-rsigner",
            "root.pem",
            "-rkey",
            "root.key",
            "-CA",
            "root.pem",
            "-issuer",
            "root.pem",
            "-cert",
            "leaf.pem",
            "-respout",
            "response.der",
            "-ndays",
            "1",
            "-resp_no_certs",
            cwd=self.dir,
        )
        original = (self.dir / "response.der").read_bytes()
        for version in ("-tls1_2", "-tls1_3"):
            for present in (True, False):

                def server(port):
                    return [
                        openssl,
                        "s_server",
                        "-quiet",
                        "-www",
                        "-accept",
                        f"{local.HOST}:{port}",
                        "-cert",
                        "leaf.pem",
                        "-key",
                        "leaf.key",
                        version,
                        *(["-status_file", "response.der"] if present else []),
                    ]

                with (
                    self.subTest(version=version, present=present),
                    local.listener(self.dir, server) as port,
                ):
                    proc = subprocess.run(
                        [
                            openssl,
                            "s_client",
                            "-connect",
                            f"{local.HOST}:{port}",
                            "-showcerts",
                            "-status",
                            "-msg",
                            "-msgfile",
                            "trace",
                            "-CAfile",
                            "root.pem",
                        ],
                        input="\n",
                        capture_output=True,
                        text=True,
                        timeout=5,
                        cwd=self.dir,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    state, der, reason = stapling.read_staple(self.dir / "trace", proc.stdout)
                    self.assertEqual(state, "PRESENT" if present else "ABSENT", reason)
                    self.assertEqual(der, original if present else None)
