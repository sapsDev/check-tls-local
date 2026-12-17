"""Regression tests for TLS/SSH evidence. No network or user credentials needed."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from checktls import probes as scan


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.args = SimpleNamespace(
            pqc_ssh="ssh",
            pqc_ssh_user="pqc-probe",
            pqc_timeout=2,
            pqc_openssl="openssl",
            pqc_ca_file=None,
            pqc_known_hosts=None,
            one_address=False,
            pqc_policy="nist",
            progress=False,
        )

    def test_ecdsa_signature_is_not_key_exchange(self):
        sample = "Peer signature type: ecdsa_secp256r1_sha256\nPeer Temp Key: X25519, 253 bits\n"
        self.assertEqual(scan.pq_tls_group(sample), "X25519")
        self.assertFalse(scan.pq_is_p256_group("SecP256r1MLKEM768"))
        self.assertFalse(scan.pq_is_p256_group("mlkem768nistp256-sha256"))
        self.assertEqual(scan.pq_tls_group("Peer Temp Key: ECDH, prime256v1, 256 bits\n"), "P-256")
        self.assertTrue(scan.pq_is_p256_group("ecdh-sha2-nistp256"))
        self.assertFalse(scan.pq_is_p256_hostkey("ecdh-sha2-nistp256"))
        self.assertTrue(scan.pq_is_p256_hostkey("sk-ecdsa-sha2-nistp256-cert-v01@openssh.com"))
        self.assertTrue(scan.pq_is_signature("ssh-mldsa44-ed25519@openssh.com"))

    def test_partial_tls_not_proof(self):
        sample = (
            "Negotiated TLS1.3 group: X25519MLKEM768\n"
            "New, (NONE), Cipher is (NONE)\nVerify return code: 0 (ok)\n"
        )
        with patch.object(scan, "pq_command", return_value=(0, sample, None)):
            p = scan.pq_tls_probe("localhost", "127.0.0.1", 443, self.args)
        self.assertFalse(p["complete"])
        self.assertFalse(p["verified"])

    def test_ssh_offer_without_newkeys(self):
        sample = (
            "debug2: local client KEXINIT proposal\n"
            "debug2: KEX algorithms: mlkem768x25519-sha256\n"
            "debug2: peer server KEXINIT proposal\n"
            "debug2: KEX algorithms: ecdh-sha2-nistp256\n"
            "debug2: host key algorithms: ecdsa-sha2-nistp256\n"
            "debug1: kex: algorithm: ecdh-sha2-nistp256\n"
            "debug1: SSH2_MSG_NEWKEYS sent\n"
            "Host key verification failed.\n"
        )
        features = dict(ssh_keys={"ecdsa-sha2-nistp256"}, ssh_kex=set(scan.SSH_PQ_KEX))
        with (
            patch.object(scan, "resolve_addresses", return_value=["127.0.0.1"]),
            patch.object(scan, "pq_command", return_value=(255, sample, None)) as command,
        ):
            r = scan.pq_scan_endpoint("SSH", "localhost", 22, self.args, features)[0]
        self.assertEqual(command.call_count, 1)
        self.assertFalse(r["passed"])
        self.assertEqual(r["p256_kex"], "OFFERED")
        self.assertEqual(r["p256_hostkey"], "OFFERED")
        self.assertEqual(r["default_probe"]["offered_kex"], ["ecdh-sha2-nistp256"])
        argv = command.call_args[0][0]
        for option in (
            "PreferredAuthentications=none",
            "PubkeyAuthentication=no",
            "PasswordAuthentication=no",
            "IdentityAgent=none",
            "UpdateHostKeys=no",
        ):
            self.assertIn(option, argv)

    def test_policy_and_verification_on_same_exchange(self):
        mlkem, sntrup = scan.SSH_MLKEM_KEX[0], scan.SSH_SNTRUP_KEX[0]

        def fake_probe(host, addr, port, args, kex, sigs):
            g = kex[0] if kex else mlkem
            return dict(
                complete=True,
                verified=(g == sntrup),
                signature="ssh-ed25519",
                group=g,
                diagnostic="",
                offered_kex=[mlkem, sntrup],
                offered_hostkeys=["ssh-ed25519"],
            )

        caps = dict(ssh_keys={"ssh-ed25519"}, ssh_kex={mlkem, sntrup})
        with (
            patch.object(scan, "resolve_addresses", return_value=["127.0.0.1"]),
            patch.object(scan, "pq_ssh_probe", side_effect=fake_probe),
        ):
            r = scan.pq_scan_endpoint("SSH", "localhost", 22, self.args, caps)[0]
            self.assertTrue(r["passed"])
            self.assertEqual(r["verified_groups"], [sntrup])
            self.assertFalse(r["policy_identity_verified"])
            self.args.pqc_policy = "hybrid"
            r = scan.pq_scan_endpoint("SSH", "localhost", 22, self.args, caps)[0]
            self.assertTrue(r["policy_identity_verified"])

    def test_hybrid_without_classical_fallback(self):
        hybrid = "SecP256r1MLKEM768"

        def fake_probe(host, addr, port, args, groups=None, sigs=None, tls12=False):
            ok = not groups or groups == [hybrid]
            return dict(
                complete=ok,
                verified=ok,
                group=hybrid if ok else "",
                signature="rsa_pss_rsae_sha256",
                protocol="TLSv1.2" if tls12 else "TLSv1.3",
                diagnostic="",
                return_code=0 if ok else 1,
            )

        caps = dict(tls_groups={hybrid.lower(), "secp256r1"}, tls_sigs=set())
        with (
            patch.object(scan, "resolve_addresses", return_value=["127.0.0.1"]),
            patch.object(scan, "pq_tls_probe", side_effect=fake_probe),
        ):
            r = scan.pq_scan_endpoint("TLS", "localhost", 443, self.args, caps)[0]
        self.assertTrue(r["p256_hybrid"])
        self.assertEqual(r["p256_kex"], "NOT_PROVEN")
        self.assertEqual(r["fallback"], "NOT_PROVEN")
        self.assertEqual(set(r["p256_probes"]), {"tls12", "tls13"})

    def test_timeout_stops_retries(self):
        with (
            patch.object(scan, "resolve_addresses", return_value=["127.0.0.1"]),
            patch.object(scan, "pq_command", return_value=(None, "", "timeout")) as command,
        ):
            r = scan.pq_scan_endpoint(
                "TLS",
                "localhost",
                443,
                self.args,
                dict(tls_groups={"x25519mlkem768"}, tls_sigs=set()),
            )[0]
        self.assertEqual(command.call_count, 1)
        self.assertFalse(r["passed"])
        self.assertEqual(r["support"], "UNKNOWN")
        self.assertEqual(r["p256_kex"], "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
