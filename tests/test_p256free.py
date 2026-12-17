"""Verify same-connection evidence and optional local dual-certificate negotiation."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from checktls import p256free, probes
from tests import test_loopback as local


def verified_probe():
    leaf = dict(role="leaf", public_key="rsaEncryption", fingerprint="example")
    root = dict(role="root", public_key="id-ecPublicKey", curve="P-384", trust_anchor=True)
    return dict(
        complete=True,
        verified=True,
        protocol="TLSv1.3",
        signature="rsa_pss_rsae_sha256",
        group="X25519MLKEM768",
        diagnostic="",
        chain=[leaf],
        verified_path=dict(status="verified", chain=[leaf, root]),
    )


class P256FreeTests(unittest.TestCase):
    def setUp(self):
        self.args = SimpleNamespace(
            pqc_policy="nist",
            one_address=False,
            progress=False,
            pqc_openssl="openssl",
            pqc_ca_file=None,
            pqc_timeout=3,
        )
        self.caps = dict(
            tls_groups={"x25519mlkem768", "secp256r1mlkem768", "secp256r1"},
            tls_sigs={"ecdsa_secp256r1_sha256", "rsa_pss_rsae_sha256"},
        )

    def scan(self):
        with patch.object(probes, "resolve_addresses", return_value=[local.HOST]):
            return probes.pq_scan_endpoint("TLS", local.HOST, 443, self.args, self.caps)[0]

    def test_allowlists(self):
        self.assertEqual(p256free.allowed_groups(self.caps["tls_groups"]), ["X25519MLKEM768"])
        self.assertEqual(
            p256free.allowed_signatures(self.caps["tls_sigs"]), ["rsa_pss_rsae_sha256"]
        )
        self.assertEqual(p256free.allowed_signatures(["rsa_pkcs1_sha256"]), [])
        self.assertFalse(p256free.allowed_groups(["P-256", "X25519", "nextHybrid"]))

    def test_only_one_additional_connection_for_requested_tls_test(self):
        with patch.object(
            probes, "pq_tls_probe", side_effect=lambda *a, **k: verified_probe()
        ) as run:
            self.assertIsNone(self.scan().get("p256_free_probe"))
            count = run.call_count
            run.reset_mock()
            self.args.test_without_p256 = True
            row = self.scan()
            extra = row["p256_free_probe"]
            self.assertEqual(run.call_count, count + 1)
            self.assertTrue(row["classical_free_probe"]["skipped"])
            self.assertEqual(run.call_args.args[4:], (["X25519MLKEM768"], ["rsa_pss_rsae_sha256"]))
            self.assertEqual(extra["requested_groups"], ["X25519MLKEM768"])
            self.assertEqual(extra["requested_signatures"], ["rsa_pss_rsae_sha256"])

    def test_unavailable_or_failed_setup_does_not_trigger_test(self):
        self.args.test_without_p256 = True
        with patch.object(probes, "pq_command", return_value=(None, "", "timeout")) as cmd:
            row = self.scan()
            self.assertEqual(cmd.call_count, 1)
            self.assertEqual(p256free.p256_free_status(row["p256_free_probe"])[0], "Not tested")
        self.caps["tls_sigs"] = {"ecdsa_secp256r1_sha256"}
        with patch.object(probes, "pq_tls_probe", return_value=verified_probe()):
            status, why = p256free.p256_free_status(self.scan()["p256_free_probe"])
            self.assertEqual(status, "Not tested")
            self.assertIn("Local TLS client", why)
        with patch.object(probes, "resolve_addresses", return_value=[]):
            row = probes.pq_scan_endpoint("TLS", local.HOST, 443, self.args, self.caps)[0]
            self.assertEqual(p256free.p256_free_status(row["p256_free_probe"])[0], "Not tested")

    def test_skip_classical_after_protocol_version_alert(self):
        self.args.test_without_p256 = True
        self.caps["tls_groups"].add("x25519")

        def attempt(host, address, port, args, groups=None, sigs=None, tls12=False):
            if groups is None or tls12:
                return dict(verified_probe(), signature="ECDSA", group="P-256", protocol="TLSv1.2")
            return dict(complete=False, verified=False, diagnostic="alert number 70", return_code=1)

        with patch.object(probes, "pq_tls_probe", side_effect=attempt):
            row = self.scan()
        for key in ["p256_free_probe", "classical_free_probe"]:
            self.assertTrue(row[key]["skipped"])
            self.assertIn("70", row[key]["diagnostic"])

    def test_exchange_signature_and_path_are_distinct(self):
        probe = verified_probe()
        for group in ["P-256", "prime256v1", "SecP256r1MLKEM768"]:
            self.assertEqual(p256free.p256_free_status(dict(probe, group=group))[0], "No")
        self.assertEqual(p256free.p256_free_status(dict(probe, group="X25519"))[0], "Yes")
        probe["chain"].append(dict(role="additional", curve="P-256"))
        self.assertEqual(p256free.p256_free_status(probe)[0], "Yes")
        probe["verified_path"]["chain"][-1]["curve"] = "secp256r1"
        self.assertEqual(p256free.p256_free_status(probe)[0], "No")
        probe = verified_probe()
        probe["signature"] = "ecdsa_secp256r1_sha256"
        self.assertEqual(p256free.p256_free_status(probe)[0], "No")
        probe.update(protocol="TLSv1.2", group="X25519")
        probe["chain"][0].update(public_key="id-ecPublicKey", curve="P-384")
        self.assertEqual(p256free.p256_free_status(probe)[0], "Yes")
        probe["chain"][0]["curve"] = "P-256"
        self.assertEqual(p256free.p256_free_status(probe)[0], "No")

    def test_incomplete_measurements_do_not_pass(self):
        self.assertEqual(p256free.p256_free_status(None)[0], "Not tested")
        for overrides in [
            {"complete": False, "diagnostic": "alert number 40"},
            {"verified": False},
            {"verified_path": {}},
            {"verified_path": {"status": "unavailable", "diagnostic": "No optional library"}},
            {"verified_path": {"status": "verified", "chain": [dict(public_key="rsaEncryption")]}},
            {"signature": ""},
            {"group": "UnrecognizedHybrid"},
            {"chain": [dict(fingerprint="different")]},
        ]:
            with self.subTest(overrides=overrides):
                self.assertEqual(
                    p256free.p256_free_status(dict(verified_probe(), **overrides))[0], "Unknown"
                )
        probe = verified_probe()
        probe["verified_path"]["chain"][-1]["curve"] = ""
        self.assertEqual(p256free.p256_free_status(probe)[0], "Unknown")


@unittest.skipUnless(local.OPENSSL, "OpenSSL required")
class AlternateCertificate(local.Loopback):
    """One TLS endpoint can serve a different key if P-256 is excluded."""

    def test_negotiated_and_constrained_handshakes(self):
        args = SimpleNamespace(
            pqc_openssl=local.OPENSSL,
            pqc_timeout=5,
            pqc_ca_file=str(self.dir / "root.pem"),
            progress=False,
            one_address=False,
            pqc_policy="nist",
            test_without_p256=True,
        )
        caps, _ = probes.read_clients(args, True, False)
        if "x25519mlkem768" not in caps["tls_groups"]:
            self.skipTest("X25519MLKEM768 required")
        local.TLSTests.make_cert(self, "root", "P-384")
        local.TLSTests.make_cert(self, "leaf", "P-256", "root")
        local.command(
            local.OPENSSL,
            "req",
            "-new",
            "-nodes",
            "-newkey",
            "rsa:2048",
            "-subj",
            "/CN=alternate",
            "-keyout",
            "rsa.key",
            "-out",
            "rsa.csr",
            cwd=self.dir,
        )
        local.command(
            local.OPENSSL,
            "x509",
            "-req",
            "-in",
            "rsa.csr",
            "-CA",
            "root.pem",
            "-CAkey",
            "root.key",
            "-days",
            "2",
            "-extfile",
            "ext.cnf",
            "-out",
            "rsa.pem",
            cwd=self.dir,
        )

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
                "-dcert",
                "rsa.pem",
                "-dkey",
                "rsa.key",
                "-tls1_3",
                "-groups",
                exchange,
                "-serverpref",
                "-sigalgs",
                "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:ecdsa_secp384r1_sha384",
            ]

        try:
            from cryptography.x509.verification import PolicyBuilder
        except (ImportError, OSError):
            PolicyBuilder = None
        expected = "Yes" if PolicyBuilder else "Unknown"
        for exchange, key in (
            ("X25519MLKEM768", "p256_free_probe"),
            ("X25519", "classical_free_probe"),
        ):
            with self.subTest(exchange=exchange), local.listener(self.dir, server) as port:
                row = probes.pq_scan_endpoint("TLS", local.HOST, int(port), args, caps)[0]
                automatic, constrained = row["default_probe"], row[key]
                self.assertEqual(p256free.p256_free_status(automatic)[0], "No", automatic)
                self.assertEqual(automatic["signature"], "ecdsa_secp256r1_sha256")
                self.assertTrue(constrained["verified"], constrained)
                self.assertEqual(constrained["group"], exchange)
                self.assertEqual(constrained["signature"], "rsa_pss_rsae_sha256")
                self.assertEqual(p256free.p256_free_status(constrained)[0], expected, constrained)
                self.assertEqual(row["passed"], exchange == "X25519MLKEM768")
                if exchange == "X25519":
                    self.assertFalse(row["successful_groups"])
                    self.assertFalse(
                        set(constrained["requested_groups"]) & set(probes.TLS_PQ_GROUPS)
                    )
                else:
                    self.assertTrue(row["forced_probes"][exchange]["verified_path"])
