"""Local X.509 integration tests. Use the same OpenSSL discovery as the scanner."""

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from checktls import trust as scan

try:
    from cryptography.x509.verification import PolicyBuilder
except ImportError:
    PolicyBuilder = None


from checktls.runtime import default_openssl

OPENSSL = shutil.which(default_openssl())


@unittest.skipUnless(OPENSSL, "OpenSSL required")
class CertificateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workdir = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.workdir.cleanup)
        folder = Path(cls.workdir.name)

        def issue(name, curve, ca=None):
            parent = ["-CA", ca + ".pem", "-CAkey", ca + ".key"] if ca else []
            is_ca = name != "server"
            cfg = (
                "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign"
                if is_ca
                else "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1"
            )
            cfg += "\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n"
            (folder / "cfg").write_text(cfg)
            newkey = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:" + curve]
            if curve == "RSA":
                newkey = ["-newkey", "rsa:2048"]
            for cmd in [
                [
                    "req",
                    "-new",
                    "-nodes",
                    "-subj",
                    "/CN=" + name,
                    *newkey,
                    "-keyout",
                    name + ".key",
                    "-out",
                    "request",
                ],
                [
                    "x509",
                    "-req",
                    "-in",
                    "request",
                    "-days",
                    "3",
                    "-out",
                    name + ".pem",
                    "-extfile",
                    "cfg",
                    "-set_serial",
                    "123",
                    *(parent or ["-signkey", name + ".key"]),
                ],
            ]:
                subprocess.run(
                    [OPENSSL, *cmd],
                    cwd=folder,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=25,
                    check=True,
                )
            return (folder / (name + ".pem")).read_text()

        cls.root = issue("root", "P-384")
        cls.issuer = issue("issuer", "P-256", "root")
        cls.server = issue("server", "RSA", "issuer")
        cls.extra = issue("extra", "P-521")
        cls.out = (
            "CONNECTED(0003)\n---\nCertificate chain\n 0 s:CN=server\n"
            + cls.server
            + " 1 s:CN=issuer\n"
            + cls.issuer
            + cls.extra
            + "---\nServer certificate\n"
            + cls.root
        )
        cls.args = SimpleNamespace(
            pqc_openssl=OPENSSL, pqc_timeout=5, pqc_ca_file=str(folder / "root.pem")
        )

    def test_extract(self):
        chain = scan.inspect_tls_certificates(self.out, self.args)
        self.assertEqual([c["role"] for c in chain], ["leaf", "intermediate", "root"])
        self.assertEqual([c["curve"] for c in chain], ["", "P-256", "P-521"])
        self.assertEqual(chain[0]["bits"], 2048)
        self.assertTrue(chain[0]["issuer_signature"].lower().startswith("ecdsa"))
        self.assertFalse(chain[0]["is_ca"])
        self.assertEqual(chain[0]["subject"], "CN=server")
        self.assertEqual(chain[0]["issuer"], "CN=issuer")
        self.assertTrue(all(len(c["fingerprint"]) == 64 and not c["read_error"] for c in chain))
        self.assertTrue(all(not c["trust_anchor"] for c in chain))
        self.assertEqual(scan.inspect_tls_certificates("", self.args), [])
        self.assertEqual(scan._cert_curve("secp256k1"), "secp256k1")

    def test_invalid(self):
        bad = "-----BEGIN CERTIFICATE-----\nQA==\n-----END CERTIFICATE-----\n"
        chain = scan.inspect_tls_certificates(bad + self.issuer, self.args)
        self.assertEqual(chain[0]["role"], "leaf")
        self.assertTrue(chain[0]["read_error"])
        self.assertEqual(chain[1]["role"], "intermediate")

    @unittest.skipUnless(PolicyBuilder, "optional cryptography>=42")
    def test_path(self):
        for name in ["localhost", "127.0.0.1"]:
            path = scan.inspect_verified_path(self.out, self.args, name)
            self.assertEqual(path["status"], "verified", path)
            self.assertEqual([c["curve"] for c in path["chain"]], ["", "P-256", "P-384"])
            self.assertTrue(path["chain"][-1]["trust_anchor"])
        for out, name in [(self.out, "example.invalid"), (self.server + self.root, "localhost")]:
            path = scan.inspect_verified_path(out, self.args, name)
            self.assertEqual(path["status"], "failed")
            self.assertFalse(path["chain"])


if __name__ == "__main__":
    unittest.main()
