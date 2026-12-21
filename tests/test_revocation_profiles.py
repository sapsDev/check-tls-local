"""Exercise issuer and revocation URI discovery without contacting any network service."""

import subprocess
import unittest
from unittest.mock import patch

from checktls.certificates import CertificateClient
from tests import test_loopback as local

ISSUER = "http://ca.example/issuer.crt"
OCSP = "http://ocsp.example"
CRL = "https://crl.example/leaf.crl"


@unittest.skipUnless(local.OPENSSL, "OpenSSL required for temporary certificates")
class RevocationProfiles(local.Loopback):
    def setUp(self):
        super().setUp()
        if "LibreSSL" in local.command(local.OPENSSL, "version"):
            self.skipTest("The certificate fixture needs the OpenSSL x509 -ext option")
        self.client = CertificateClient(local.OPENSSL)

    def check_profile(self, *, ocsp, crl):
        # A CA Issuers URI belongs in all four profiles. It is never a status responder.
        aia = "authorityInfoAccess=caIssuers;URI:" + ISSUER
        if ocsp:
            aia += ",OCSP;URI:" + OCSP
        config = [
            "[req]",
            "distinguished_name=subject",
            "prompt=no",
            "x509_extensions=extensions",
            "[subject]",
            "CN=server.example",
            "[extensions]",
            "basicConstraints=critical,CA:FALSE",
            aia,
        ]
        if crl:
            config.append("crlDistributionPoints=URI:" + CRL)
        (self.dir / "cert.cnf").write_text("\n".join(config) + "\n", encoding="ascii")
        pem = local.command(
            local.OPENSSL,
            "req",
            "-config",
            "cert.cnf",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            "leaf.key",
            cwd=self.dir,
        )
        self.assertEqual(self.client.extract_ocsp_uris(pem, timeout=5), [OCSP] if ocsp else [])
        self.assertEqual(self.client.extract_crl_uris(pem, timeout=5), [CRL] if crl else [])
        self.assertEqual(self.client.extract_ca_issuer_uris(pem, timeout=5), [ISSUER])

    def test_zerossl_style_ocsp_only(self):
        self.check_profile(ocsp=True, crl=False)

    def test_harica_style_crl_only(self):
        self.check_profile(ocsp=False, crl=True)

    def test_both_methods(self):
        self.check_profile(ocsp=True, crl=True)

    def test_only_ca_issuers(self):
        self.check_profile(ocsp=False, crl=False)


class OpenSSLCompatibility(unittest.TestCase):
    def test_empty_ocsp_uri_uses_only_ocsp_entries_in_authority_information_access(self):
        # OpenSSL 3.5.10 suppresses -ocsp_uri when -ext crlDistributionPoints follows.
        # Simulate the missing output even on versions that print both.
        outputs = {
            ("-ocsp_uri",): "",
            ("-ext", "authorityInfoAccess"): (
                "Authority Information Access:\n"
                f"    CA Issuers - URI:{ISSUER}\n"
                f"    OCSP - URI:{OCSP}\n"
            ),
            ("-ext", "crlDistributionPoints"): (
                f"X509v3 CRL Distribution Points:\n    Full Name:\n      URI:{CRL}\n"
            ),
        }

        def x509(pem, arguments, *, timeout):
            output = outputs[tuple(arguments)]
            return subprocess.CompletedProcess(arguments, 0, output, "")

        client = CertificateClient("openssl")
        with patch.object(CertificateClient, "openssl_x509", side_effect=x509) as run:
            self.assertEqual(client.extract_ocsp_uris("leaf", timeout=5), [OCSP])
            self.assertEqual(client.extract_crl_uris("leaf", timeout=5), [CRL])
        self.assertEqual({tuple(c.args[1]) for c in run.call_args_list}, set(outputs))
