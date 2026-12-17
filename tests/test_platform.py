"""OS-dependent behavior, exercised with local processes and simulated utilities."""

import os
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path, PureWindowsPath
from types import SimpleNamespace
from unittest.mock import patch

from checktls import probes
from checktls import runtime as scan


class PlatformTests(unittest.TestCase):
    def test_subprocess_input_and_decoding(self):
        code = "import sys; print(sys.stdin.read()); sys.stderr.buffer.write(bytes([0xff]))"
        reply = scan.run_command([sys.executable, "-c", code], timeout=10, input_text="example")
        self.assertEqual(reply.stdout.strip(), "example")
        self.assertEqual(reply.stderr, "\ufffd")

    def test_ping_options(self):
        host = "192.0.2.1"
        for platform, expected in [
            ("win32", ["ping.exe", "/n", "1", "/w", "2000", host]),
            ("sunos5", ["/usr/sbin/ping", host, "2"]),
            ("darwin", ["ping", "-c", "1", "-W", "2000", host]),
            ("linux", ["ping", "-c", "1", "-W", "2", host]),
        ]:
            with (
                self.subTest(platform=platform),
                patch.object(sys, "platform", platform),
                patch.object(scan, "run_command") as run,
            ):
                run.return_value.returncode = 0
                self.assertTrue(scan.ping_check(host, timeout=2))
                self.assertEqual(run.call_args.args[0], expected)

    def test_optional_network_tools(self):
        with (
            patch("shutil.which", return_value=None),
            patch.object(scan, "run_command", side_effect=FileNotFoundError()) as run,
        ):
            self.assertEqual(scan.resolve_cname("mail.example"), "-")
            run.assert_not_called()
            self.assertFalse(scan.ping_check("mail.example"))

    def test_cname_cycle_and_literal_addresses(self):
        replies = [
            subprocess.CompletedProcess([], 0, stdout=s)
            for s in ("mail.example.\n", "WWW.example.\n")
        ]
        with (
            patch("shutil.which", return_value="dig"),
            patch.object(scan, "run_command", side_effect=replies) as run,
        ):
            self.assertEqual(scan.resolve_cname("2001:db8::1"), "-")
            self.assertEqual(scan.resolve_cname("192.0.2.1"), "-")
            self.assertEqual(scan.resolve_cname("www.example"), "mail.example")
            self.assertEqual(run.call_count, 2)

    def test_address_order(self):
        first = (socket.AF_INET6, 1, 6, "", ("2001:db8::1", 443, 0, 0))
        second = (socket.AF_INET, 1, 6, "", ("192.0.2.1", 443))
        with patch("socket.getaddrinfo", return_value=[first, second, first]):
            self.assertEqual(
                scan.resolve_addresses("www.example", 443), ["2001:db8::1", "192.0.2.1"]
            )

    def test_windows_tool_discovery_and_override(self):
        with tempfile.TemporaryDirectory() as folder:
            exe = Path(folder) / "OpenSSL-Win64" / "bin" / "openssl.exe"
            exe.parent.mkdir(parents=True)
            exe.touch()
            with (
                patch.object(sys, "platform", "win32"),
                patch("shutil.which", return_value=None),
                patch.dict(os.environ, {"ProgramFiles": folder}),
            ):
                self.assertEqual(scan.default_openssl(), str(exe))
                args = SimpleNamespace(
                    pqc_openssl="custom", pqc_ssh="ssh", pqc_ca_file=None, pqc_known_hosts=None
                )
                scan.tool_paths(args)
                self.assertEqual(args.pqc_openssl, "custom")

    def test_ssh_path_with_spaces_and_percent(self):
        value = probes.ssh_path_option(PureWindowsPath(r"C:\Test User\100%\known_hosts"))
        self.assertEqual(value, '"C:/Test User/100%%/known_hosts"')

    def test_isolated_ssh_config(self):
        def inspect(command, timeout):
            config = Path(command[command.index("-F") + 1])
            self.assertEqual(config.read_bytes(), b"")
            self.assertIn("GlobalKnownHostsFile=" + probes.ssh_path_option(config), command)
            self.assertIn("StrictHostKeyChecking=yes", command)
            self.assertIn("HostKeyAlias=[www.example]:2222", command)
            self.assertIn("PasswordAuthentication=no", command)
            self.assertIn("PubkeyAuthentication=no", command)
            self.assertIn("IdentityAgent=none", command)
            self.assertEqual(command[-1], "192.0.2.1")
            return 255, "Host key verification failed.", None

        args = SimpleNamespace(
            pqc_ssh="ssh", pqc_known_hosts="trusted hosts", pqc_timeout=2, pqc_ssh_user="test"
        )
        with patch.object(probes, "pq_command", side_effect=inspect) as mocked:
            probe = probes.pq_ssh_probe("www.example", "192.0.2.1", 2222, args)
            command = mocked.call_args.args[0]
            self.assertFalse(Path(command[command.index("-F") + 1]).exists())
            self.assertFalse(probe["verified"])


if __name__ == "__main__":
    unittest.main()
