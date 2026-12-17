"""Local preflight tests with synthetic program responses and no network traffic."""

import contextlib
import io
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from checktls import cli, preflight, probes


class LocalChecks(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        for call in ("socket.getaddrinfo", "socket.create_connection", "subprocess.run"):
            stack.enter_context(patch(call, side_effect=AssertionError(call)))
        self.answers = {
            "version": "OpenSSL 3.5.0",
            "list -tls1_3 -tls-groups": "secp256r1:X25519MLKEM768:SecP256r1MLKEM768",
            "list -tls-signature-algorithms": "mldsa44:mldsa65:rsa_pss_rsae_sha256",
            "-V": "OpenSSH_10.6p2",
            "-Q kex": "mlkem768x25519-sha256",
            "-Q HostKeyAlgorithms": "ssh-ed25519",
        }

        def command(argv, **kwargs):
            response = self.answers[" ".join(argv[1:])]
            if isinstance(response, Exception):
                raise response
            return subprocess.CompletedProcess(
                argv, 1 if response is None else 0, response or "", ""
            )

        self.command = stack.enter_context(patch.object(probes, "run_command", side_effect=command))

    def call(self, *flags, code=0):
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                result = cli.main(list(flags))
            except SystemExit as exc:
                result = exc.code
        self.assertEqual(result, code, err.getvalue() + out.getvalue())
        return out.getvalue() + err.getvalue()

    def test_tls_only_uses_full_selected_path_and_separates_python(self):
        self.answers["version"] += "\x1b[2J"
        with (
            patch(
                "shutil.which",
                side_effect=lambda path: "tools/custom" if path == "custom" else None,
            ),
            patch("ssl.OPENSSL_VERSION", "LibreSSL Python"),
        ):
            text = self.call(
                "--check-tools", "--services", "https,pop3s", "--pqc-openssl", "custom"
            )
        self.assertIn(os.path.abspath("tools/custom"), text)
        self.assertIn("LibreSSL Python", text)
        self.assertIn("OpenSSL 3.5.0", text)
        self.assertIn("X25519MLKEM768", text)
        self.assertIn("mldsa44", text)
        self.assertIn("Standalone P-256 listed", text)
        self.assertNotIn("SSH", text)
        self.assertNotIn("\x1b", text)
        self.assertEqual(self.command.call_count, 3)
        self.assertTrue(
            all(
                c.args[0][0] == os.path.abspath("tools/custom") for c in self.command.call_args_list
            )
        )

    def test_version_does_not_imply_algorithm_support(self):
        self.answers["list -tls1_3 -tls-groups"] = "secp256r1:MLKEM512"
        text = self.call("--check-tools", "--services", "https", code=1)
        self.assertIn("LIMITED", text)
        self.assertIn("X25519MLKEM768 missing", text)
        self.assertIn("MLKEM512", text)
        self.assertIn("--pqc-openssl", text)
        self.call("--check-tools", "--services", "https", "--require-ready", code=2)

    def test_unsupported_query_and_missing_executable(self):
        self.answers["version"] = "LibreSSL 3.3.6"
        self.answers["list -tls1_3 -tls-groups"] = None
        self.assertIn(
            "Could not list TLS 1.3 groups",
            self.call("--check-tools", "--services", "https", code=1),
        )
        self.answers["version"] = FileNotFoundError()
        out = self.call("--check-tools", "--services", "https", "--width", "60", code=1)
        self.assertIn("UNAVAILABLE", out)
        self.assertIn("--pqc-openssl", out)
        self.assertLessEqual(max(map(len, out.splitlines())), 60)

    def test_ssh_scope_and_hybrid_policy(self):
        self.answers["-Q kex"] = "sntrup761x25519-sha512"
        text = self.call("--check-tools", "--services", "ssh", code=1)
        self.assertIn("No ML-KEM exchange", text)
        self.assertNotIn("OpenSSL CLI", text)
        self.assertIn(
            "sntrup761x25519-sha512",
            self.call("--check-tools", "--ssh-only", "--pqc-policy", "hybrid"),
        )
        both = self.call("--check-tools", code=1)
        self.assertIn("TLS PQ exchange", both)
        self.assertIn("SSH PQ exchange", both)

    def test_optional_checks_are_separate_from_exchange_requirements(self):
        self.answers["list -tls-signature-algorithms"] = "rsa_pss_rsae_sha256"
        with patch.object(preflight, "_path_api", return_value=False):
            text = self.call(
                "--check-tools", "--services", "https", "--test-without-p256", "--require-ready"
            )
        self.assertIn("No ML-DSA listed", text)
        self.assertIn("Install cryptography", text)
        self.assertIn("Local PQ groups and signatures allow a trial", text)
        self.answers["list -tls1_3 -tls-groups"] = "SecP256r1MLKEM768"
        text = self.call("--check-tools", "--services", "https", "--test-without-p256", code=1)
        self.assertIn("No usable combination", text)

    def test_required_readiness_stops_before_download_or_network(self):
        self.answers["list -tls1_3 -tls-groups"] = "x25519"
        with (
            patch.object(cli, "prepare_engine", side_effect=AssertionError()),
            patch.object(cli, "baseline_checks", side_effect=AssertionError()),
            patch.object(cli, "pq_scan_endpoint", side_effect=AssertionError()),
        ):
            text = self.call("--require-ready", "--tls-scan", "rating", "example.invalid", code=2)
        self.assertIn("X25519MLKEM768", text)
        self.assertIn("no servers contacted", text)

    def test_limited_client_still_collects_evidence_without_gate(self):
        self.answers["list -tls1_3 -tls-groups"] = None
        with (
            patch.object(cli, "baseline_checks", return_value=[]) as baseline,
            patch.object(cli, "pq_scan_endpoint", return_value=[]) as probe,
            patch.object(cli, "finish_reports", return_value=0) as display,
        ):
            text = self.call("--progress", "example.invalid")
        self.assertIn("LIMITED", text)
        baseline.assert_called_once()
        probe.assert_called_once()
        rows = display.call_args.args[2].readiness
        self.assertTrue(all(set(row) == {"name", "status", "detail", "action"} for row in rows))
        self.assertIn("LIMITED", {r["status"] for r in rows})

    def test_incompatible_modes_fail_before_starting_programs(self):
        for flag in ("--test-without-p256", "--require-ready"):
            for args in (
                ["--demo"],
                ["--from-json", "sample.json"],
                ["--pqc", "off"],
                ["--prepare-testssl"],
                ["--list-tables"],
            ):
                with self.subTest(flag=flag, args=args):
                    self.call(flag, *args, code=2)
        self.call("--test-without-p256", "--services", "ssh", "example.invalid", code=2)
        self.call("--test-without-p256", "--check-tools", "--ssh-only", code=2)
        self.command.assert_not_called()

    def test_demo_and_replay_never_probe_local_tools(self):
        with tempfile.TemporaryDirectory() as folder:
            source = str(Path(folder) / "run.json")
            self.call("--demo", "--json", source)
            self.call("--from-json", source)
        self.command.assert_not_called()

    def test_unreadable_trust_file_fails_before_checks_for_selected_service(self):
        with tempfile.TemporaryDirectory() as folder:
            path = str(Path(folder) / "missing")
            text = self.call(
                "--check-tools", "--services", "ssh", "--pqc-known-hosts", path, code=2
            )
            self.assertIn("cannot read trust file", text)
            self.command.assert_not_called()
            self.call("--check-tools", "--services", "https", "--pqc-known-hosts", path)

    def test_baseline_only_does_not_check_pq_algorithms(self):
        text = self.call("--check-tools", "--pqc", "off")
        self.assertNotIn("PQ exchange", text)
        self.assertNotIn("SSH client", text)
        self.assertIn("OpenSSL CLI", text)
        self.command.assert_called_once()


if __name__ == "__main__":
    unittest.main()
