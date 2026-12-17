"""Run with python3 -m unittest -v tests.test_loopback from the release directory.

All services bind to 127.0.0.1 only, use temporary keys and are removed on
exit. No testssl.sh, OCSP, login, authentication credentials or Internet
access. SSH tests require a non-root user. Set SCANNER to override the
path if the script is in another directory.
"""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import contextmanager
from pathlib import Path

DEFAULT_TOOL = Path(__file__).resolve().parents[1] / "check_tls_local.py"
TOOL = Path(os.getenv("SCANNER") or os.getenv("PQ_SCANNER") or DEFAULT_TOOL).resolve()
HOST = "127.0.0.1"
OPENSSL = shutil.which("openssl")
if sys.platform == "darwin":
    OPENSSL = (
        shutil.which("/opt/homebrew/opt/openssl@3/bin/openssl")
        or shutil.which("/usr/local/opt/openssl@3/bin/openssl")
        or OPENSSL
    )
SSH = shutil.which("ssh")
SSHD = shutil.which("sshd") or ("/usr/sbin/sshd" if Path("/usr/sbin/sshd").is_file() else None)
KEYGEN = shutil.which("ssh-keygen")


def command(*argv, cwd=None):
    result = subprocess.run(argv, cwd=cwd, text=True, capture_output=True, timeout=15)
    if result.returncode:
        raise AssertionError(f"{argv[0]} {argv[1]} failed: {result.stderr}")
    return result.stdout


@contextmanager
def listener(directory, make_args, optional=False):
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        port = sock.getsockname()[1]
    with tempfile.TemporaryFile() as log:
        daemon = subprocess.Popen(
            make_args(port),
            cwd=directory,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        try:
            deadline = time.monotonic() + 5
            while daemon.poll() is None and time.monotonic() < deadline:
                try:
                    with socket.create_connection((HOST, port), timeout=0.15):
                        break
                except OSError:
                    time.sleep(0.03)
            else:
                log.seek(0)
                msg = "Cannot start loopback fixture: " + log.read(1500).decode(errors="replace")
                if optional:
                    raise unittest.SkipTest(msg)
                raise AssertionError(msg)
            yield str(port)
        finally:
            if daemon.poll() is None:
                daemon.terminate()
                try:
                    daemon.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait(timeout=3)


class Loopback(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    @contextmanager
    def local_sshd(self, exchange, key_type):
        if exchange not in command(SSH, "-Q", "kex").splitlines():
            self.skipTest("SSH client lacks " + exchange)
        key = str(self.dir / "key")
        command(KEYGEN, "-q", "-t", key_type, "-N", "", "-f", key, cwd=self.dir)

        def server(port):
            argv = [
                os.path.abspath(SSHD),
                "-D",
                "-e",
                "-f",
                "/dev/null",
                "-h",
                key,
                "-p",
                str(port),
            ]
            for option in (
                "ListenAddress=" + HOST,
                "PidFile=" + str(self.dir / "pid"),
                "DenyUsers=*",
                "PasswordAuthentication=no",
                "UseDNS=no",
                "KbdInteractiveAuthentication=no",
                "PubkeyAuthentication=no",
                "MaxSessions=0",
                "DisableForwarding=yes",
                "KexAlgorithms=" + exchange,
            ):
                argv.extend(["-o", option])
            return argv

        with listener(self.dir, server, optional=True) as port:
            known = self.dir / "known_hosts"
            known.write_text(f"[{HOST}]:{port} " + (self.dir / "key.pub").read_text())
            yield ["--ssh-only", "--pqc-ssh", SSH, "--ssh-port", port], known

    def scan_report(self, *args):
        data = self.dir / "report.json"
        page = self.dir / "report.html"
        for path in (data, page):
            path.unlink(missing_ok=True)
        result = subprocess.run(
            [
                sys.executable,
                str(TOOL),
                "--no-color",
                "--pqc-timeout",
                "3",
                "--one-address",
                "--json",
                str(data),
                "--html",
                str(page),
                *args,
                HOST,
            ],
            capture_output=True,
            encoding="utf-8",
            cwd=self.dir,
            timeout=50,
        )
        self.assertIn(result.returncode, (0, 1), result.stderr + result.stdout)
        self.assertTrue(data.is_file() and page.is_file(), result.stderr + result.stdout)
        report = json.loads(data.read_text(encoding="utf-8"))
        self.assertEqual(result.returncode, report["admin"]["exit_code"])
        return result.stdout, page.read_text(encoding="utf-8"), report

    def scan(self, *args):
        stdout, html, report = self.scan_report(*args)
        self.assertEqual(len(report["pqc"]["results"]), 1)
        address = report["pqc"]["results"][0]
        self.assertEqual(address["address"], HOST)
        service = report["admin"]["services"][0]
        self.assertIn(service["status"], ("OK", "UNKNOWN", "REVIEW", "ACTION"))
        self.assertIn(service["status"], stdout.upper())
        self.assertIn(service["status"], html.upper())
        self.assertIn(HOST, html)
        self.assertIn(HOST, stdout)
        self.assertNotIn("\x1b", stdout)
        return address, service


@unittest.skipUnless(OPENSSL, "openssl not available")
class TLSTests(Loopback):
    @classmethod
    def setUpClass(cls):
        check = subprocess.run(
            [OPENSSL, "list", "-tls1_3", "-tls-groups"], capture_output=True, text=True, timeout=5
        )
        cls.groups = check.stdout.lower().strip().split(":")
        if "x25519mlkem768" not in cls.groups:
            raise unittest.SkipTest("Use OpenSSL with X25519MLKEM768 on PATH for these tests")

    def make_cert(self, name, curve, issuer=None):
        is_ca = name != "leaf"
        ext = [
            "basicConstraints=critical,CA:" + ("TRUE" if is_ca else "FALSE"),
            "keyUsage=critical," + ("keyCertSign,cRLSign" if is_ca else "digitalSignature"),
            "subjectKeyIdentifier=hash",
            "authorityKeyIdentifier=keyid:always",
        ]
        if not is_ca:
            ext += ["extendedKeyUsage=serverAuth", "subjectAltName=IP:" + HOST]
        command(
            OPENSSL,
            "req",
            "-new",
            "-nodes",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:" + curve,
            "-subj",
            "/CN=" + name,
            "-keyout",
            name + ".key",
            "-out",
            name + ".csr",
            cwd=self.dir,
        )
        (self.dir / "ext.cnf").write_text("\n".join(ext) + "\n", encoding="ascii")
        signer = (
            ["-CA", issuer + ".pem", "-CAkey", issuer + ".key"]
            if issuer
            else ["-signkey", name + ".key"]
        )
        command(
            OPENSSL,
            "x509",
            "-req",
            "-in",
            name + ".csr",
            *signer,
            "-extfile",
            "ext.cnf",
            "-days",
            "2",
            "-out",
            name + ".pem",
            cwd=self.dir,
        )

    def check_tls(self, groups, *, tls="-tls1_3", leaf="P-384", ca="P-384", omit_ca=False):
        self.make_cert("root", "P-384")
        self.make_cert("issuer", ca, "root")
        self.make_cert("leaf", leaf, "issuer")
        chain = [] if omit_ca else ["-cert_chain", "issuer.pem"]

        def server(port):
            return [
                OPENSSL,
                "s_server",
                "-quiet",
                "-www",
                "-serverpref",
                "-accept",
                f"{HOST}:{port}",
                "-cert",
                "leaf.pem",
                "-key",
                "leaf.key",
                *chain,
                tls,
                "-groups",
                groups,
            ]

        with listener(self.dir, server) as port:
            return self.scan(
                "--pqc-only",
                "--pqc-openssl",
                OPENSSL,
                "--port",
                port,
                "--pqc-ca-file",
                str(self.dir / "root.pem"),
            )

    def test_local_baseline_and_direct_mail_tls(self):
        """Run the actual certificate reader and PQ test on the same local TLS port."""
        self.make_cert("root", "P-384")
        self.make_cert("leaf", "P-384", "root")

        def server(port):
            return [
                OPENSSL,
                "s_server",
                "-quiet",
                "-www",
                "-accept",
                f"{HOST}:{port}",
                "-cert",
                "leaf.pem",
                "-key",
                "leaf.key",
                "-tls1_3",
                "-groups",
                "X25519MLKEM768",
            ]

        with listener(self.dir, server) as port:
            _, _, report = self.scan_report(
                "--services",
                f"pop3s:{port}",
                "--no-ping",
                "--revocation",
                "off",
                "--pqc-openssl",
                OPENSSL,
                "--pqc-ca-file",
                str(self.dir / "root.pem"),
            )
        baseline = report["results"][0]["local"]
        self.assertTrue(baseline["date_valid"])
        self.assertIsNone(baseline["http_detected"])
        self.assertEqual(baseline["common_name"], "leaf")
        self.assertEqual(report["scanner"]["mode"], "off")
        self.assertTrue(report["pqc"]["results"][0]["policy_identity_verified"])
        self.assertEqual(report["admin"]["endpoints"][0]["service_type"], "POP3S")

    @unittest.skipUnless(
        SSH and SSHD and KEYGEN and getattr(os, "geteuid", lambda: 0)() != 0,
        "requires non-root Unix user, OpenSSH client, keygen and server",
    )
    def test_three_services_one_address(self):
        # Two direct TLS listeners emulate the handshake layer only. No mail
        # commands, HTTP requests, login attempts or external hosts are needed.
        self.make_cert("root", "P-384")
        self.make_cert("issuer", "P-384", "root")
        self.make_cert("leaf", "P-384", "issuer")

        def tls(groups):
            return listener(
                self.dir,
                lambda port: [
                    OPENSSL,
                    "s_server",
                    "-quiet",
                    "-www",
                    "-accept",
                    f"{HOST}:{port}",
                    "-cert",
                    "leaf.pem",
                    "-key",
                    "leaf.key",
                    "-cert_chain",
                    "issuer.pem",
                    "-tls1_3",
                    "-groups",
                    groups,
                ],
            )

        exchange = "mlkem768x25519-sha256"
        with (
            tls("X25519MLKEM768") as web,
            tls("X25519") as mail,
            self.local_sshd(exchange, "ed25519") as (ssh_args, known),
        ):
            ssh = ssh_args[ssh_args.index("--ssh-port") + 1]
            original = known.read_bytes()
            _, _, report = self.scan_report(
                "--pqc-only",
                "--services",
                f"https:{web},pop3s:{mail},ssh:{ssh}",
                "--pqc-openssl",
                OPENSSL,
                "--pqc-ca-file",
                str(self.dir / "root.pem"),
                "--pqc-ssh",
                SSH,
                "--pqc-known-hosts",
                str(known),
            )
            self.assertEqual(known.read_bytes(), original)

        expected = {
            int(web): ("HTTPS", "TLS", "X25519MLKEM768", True),
            int(mail): ("POP3S", "TLS", "X25519", False),
            int(ssh): ("SSH", "SSH", exchange, True),
        }
        probes = report["pqc"]["results"]
        endpoints = report["admin"]["endpoints"]
        self.assertCountEqual([r["port"] for r in probes], expected.keys())
        self.assertCountEqual([r["port"] for r in endpoints], expected.keys())
        self.assertEqual(len(report["admin"]["services"]), 3)
        for row in endpoints:
            label, proto, _, _ = expected[row["port"]]
            self.assertEqual(
                (row["service_type"], row["protocol"], row["address"]), (label, proto, HOST)
            )
        for r in probes:
            _, proto, group, passed = expected[r["port"]]
            self.assertEqual((r["protocol"], r["address"]), (proto, HOST))
            self.assertTrue(r["default_probe"]["verified"])
            self.assertEqual(r["default_probe"]["group"].lower(), group.lower())
            self.assertEqual(r["passed"], passed)
            self.assertEqual(r["policy_identity_verified"], passed)
        self.assertEqual(report["admin"]["exit_code"], 1)

    def test_tls12_p256_key_exchange(self):
        r, service = self.check_tls("P-256", tls="-tls1_2", leaf="P-256")
        self.assertEqual(r["default_probe"]["protocol"], "TLSv1.2")
        self.assertTrue(r["default_probe"]["verified"])
        self.assertEqual(r["p256_kex"], "DEFAULT")
        self.assertFalse(r["passed"])
        self.assertEqual(service["status"], "ACTION")

    def test_hybrid_exchange_does_not_hide_p256_server_key(self):
        r, service = self.check_tls("X25519MLKEM768", leaf="P-256")
        self.assertTrue(r["passed"])
        self.assertTrue(r["policy_identity_verified"])
        self.assertIn(r["p256_kex"], ("UNKNOWN", "NOT_PROVEN"))
        self.assertEqual(r["default_probe"]["chain"][0]["curve"], "P-256")
        self.assertEqual(service["status"], "REVIEW")
        codes = {issue["code"] for issue in service["issues"]}
        self.assertIn("P256_LEAF", codes)
        self.assertFalse({"P256_KEX", "P256_CA", "P256_CA_SENT"} & codes)

    def test_pq_supported_but_classical_selected_by_default(self):
        r, service = self.check_tls("X25519:X25519MLKEM768")
        self.assertEqual(r["default_probe"]["group"].lower(), "x25519")
        self.assertEqual(r["default"], "CLASSICAL")
        self.assertIn("X25519MLKEM768", r["successful_groups"])
        self.assertTrue(r["policy_identity_verified"])
        self.assertIn("DEFAULT_CLASSIC", {i["code"] for i in service["issues"]})
        self.assertNotEqual(service["status"], "OK")

    def test_p256_intermediate_distinct_from_server_key(self):
        r, service = self.check_tls("X25519MLKEM768", ca="P-256")
        d = r["default_probe"]
        self.assertTrue(d["verified"])
        self.assertTrue(r["passed"])
        self.assertEqual(
            [(key["role"], key["curve"]) for key in d["chain"]],
            [("leaf", "P-384"), ("intermediate", "P-256")],
        )
        path = d["verified_path"]
        if path["status"] != "unavailable":
            self.assertEqual(path["status"], "verified", path.get("diagnostic"))
            self.assertEqual(path["chain"][-1]["curve"], "P-384")
            self.assertTrue(path["chain"][-1]["trust_anchor"])
        self.assertNotEqual(service["status"], "OK")
        codes = {issue["code"] for issue in service["issues"]}
        self.assertIn("P256_CA" if path["status"] == "verified" else "P256_CA_SENT", codes)
        self.assertNotIn("P256_LEAF", codes)

    def test_missing_intermediate_cannot_authenticate_peer(self):
        r, service = self.check_tls("X25519MLKEM768", omit_ca=True)
        self.assertTrue(r["default_probe"]["complete"])
        self.assertFalse(r["default_probe"]["verified"])
        self.assertIn("X25519MLKEM768", r["successful_groups"])
        self.assertFalse(r["policy_identity_verified"])
        self.assertNotEqual(service["status"], "OK")

    def test_separate_p256_fallback(self):
        r, service = self.check_tls("X25519MLKEM768:P-256")
        self.assertIn("X25519MLKEM768", r["successful_groups"])
        self.assertIn(r["p256_kex"], ("CONFIRMED", "DEFAULT"))
        self.assertEqual(r["fallback"], "YES")
        issue = next(i for i in service["issues"] if i["code"] == "P256_KEX")
        self.assertEqual(issue["tone"], "info" if r["p256_kex"] == "CONFIRMED" else "warn")
        if r["default_probe"]["verified_path"]["status"] == "verified":
            self.assertEqual(service["status"], "OK" if r["p256_kex"] == "CONFIRMED" else "REVIEW")

    def test_hybrid_with_p256_is_not_a_plain_p256_exchange(self):
        if "secp256r1mlkem768" not in self.groups:
            self.skipTest("No hybrid SecP256r1MLKEM768 in OpenSSL")
        r, service = self.check_tls("SecP256r1MLKEM768")
        self.assertTrue(r["p256_hybrid"])
        self.assertTrue(r["passed"])
        self.assertTrue(r["policy_identity_verified"])
        self.assertIn(r["p256_kex"], ("UNKNOWN", "NOT_PROVEN"))
        self.assertNotEqual(r["fallback"], "YES")
        self.assertNotIn("P256_KEX", {i["code"] for i in service["issues"]})


@unittest.skipUnless(
    SSH and SSHD and KEYGEN and getattr(os, "geteuid", lambda: 0)() != 0,
    "requires non-root Unix user, OpenSSH client, keygen and server",
)
class SSHTests(Loopback):
    def test_hybrid_identity_requires_trusted_host_key(self):
        with self.local_sshd("mlkem768x25519-sha256", "ecdsa") as (args, known):
            original = known.read_bytes()
            r, service = self.scan(*args, "--pqc-known-hosts", str(known))
            self.assertTrue(r["passed"])
            self.assertTrue(r["policy_identity_verified"])
            self.assertEqual(r["p256_hostkey"], "DEFAULT")
            self.assertIn("P256_HOST", {i["code"] for i in service["issues"]})
            self.assertNotEqual(service["status"], "OK")
            self.assertEqual(known.read_bytes(), original)
            unpinned, _ = self.scan(*args)
            self.assertTrue(unpinned["default_probe"]["complete"])
            self.assertFalse(unpinned["policy_identity_verified"])

    def test_ssh_p256_exchange_with_non_p256_key(self):
        with self.local_sshd("ecdh-sha2-nistp256", "ed25519") as (args, known):
            r, service = self.scan(*args, "--pqc-known-hosts", str(known))
            self.assertTrue(r["default_probe"]["verified"])
            self.assertEqual(r["p256_kex"], "DEFAULT")
            self.assertIn(r["p256_hostkey"], ("NOT_PROVEN", "UNKNOWN"))
            self.assertFalse(r["passed"])
            self.assertEqual(service["status"], "ACTION")

    def test_incorrect_ssh_pin_is_not_an_authenticated_exchange(self):
        with self.local_sshd("mlkem768x25519-sha256", "ed25519") as (args, known):
            command(KEYGEN, "-q", "-t", "ed25519", "-N", "", "-f", "other", cwd=self.dir)
            known.write_text(
                known.read_text().split()[0] + " " + (self.dir / "other.pub").read_text()
            )
            original = known.read_bytes()
            r, service = self.scan(*args, "--pqc-known-hosts", str(known))
            self.assertEqual(known.read_bytes(), original)
            self.assertFalse(r["default_probe"]["complete"])
            self.assertFalse(r["policy_identity_verified"])
            self.assertFalse(r["passed"])
            self.assertNotEqual(service["status"], "OK")
            self.assertIn("SSH_TRUST", {i["code"] for i in service["issues"]})


if __name__ == "__main__":
    unittest.main()
