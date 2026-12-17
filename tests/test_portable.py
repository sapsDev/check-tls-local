"""Offline tests for the public command and self-contained application."""

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from zipfile import ZipFile

from checktls import SCRIPT_VERSION, cli, options, runtime
from checktls.certificates import CertificateClient, parse_openssl_time
from tools.build import build


class PortableApp(unittest.TestCase):
    def setUp(self):
        area = TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.folder = Path(area.name) / "Report space"
        self.folder.mkdir()
        self.app = self.folder / "check-tls-local.pyz"
        build(self.app)

    def launch(self, *flags, status=0):
        completed = subprocess.run(
            [sys.executable, "-I", "-S", str(self.app), *flags],
            capture_output=True,
            encoding="utf-8",
            cwd=self.folder,
            timeout=20,
            env=dict(os.environ, PYTHONIOENCODING="ascii", NO_COLOR="1"),
        )
        self.assertEqual(completed.returncode, status, completed.stderr)
        self.assertNotIn("Traceback", completed.stderr)
        self.assertNotIn("\x1b", completed.stdout)
        return completed

    def test_reproducible_and_self_contained(self):
        other = self.folder / "second.pyz"
        build(other)
        self.assertEqual(self.app.read_bytes(), other.read_bytes())
        with ZipFile(self.app) as archive:
            self.assertIn(b"MIT License", archive.read("LICENSE"))
            self.assertTrue(
                all(
                    p in ("LICENSE", "__main__.py")
                    or (p.startswith("checktls/") and p.endswith(".py"))
                    for p in archive.namelist()
                )
            )
        self.assertIn(SCRIPT_VERSION, self.launch("--version").stdout)

    def test_archive_and_offline_replay_without_site_packages(self):
        report = self.folder / "offline run.json"
        result = self.launch("--demo", "--json", str(report), "--details", "none")
        self.assertIn("IPv4:995", result.stdout)
        self.assertNotIn("<html", result.stdout.lower())
        original = report.read_bytes()
        replay = self.launch("--from-json", str(report), "--tables", "ssh,cert")
        self.assertIn("--tables ssh", replay.stdout)
        self.assertEqual(report.read_bytes(), original)
        self.assertEqual(json.loads(original)["admin"]["version"], SCRIPT_VERSION)

    def test_invalid_snapshot_and_output_error(self):
        path = self.folder / "not a report.json"
        path.write_text("{}", encoding="utf-8")
        self.launch("--from-json", str(path), status=2)
        self.launch("--demo", "--json", str(self.folder / "missing" / "new.json"), status=2)

    def test_bom_inventory(self):
        inventory = self.folder / "hosts.txt"
        inventory.write_bytes(
            b"\xef\xbb\xbfWEB.EXAMPLE.\r\nweb.example # duplicate\r\n2001:db8::4\r\n"
        )
        self.assertEqual(options.load_hostnames([], str(inventory)), ["web.example", "2001:db8::4"])

    def test_grading_requires_opt_in(self):
        parser = options.build_parser()
        for args, mode in [
            ([], "off"),
            (["--testssl", "local.sh"], "rating"),
            (["--tls-scan", "full"], "full"),
        ]:
            values = parser.parse_args(args)
            cli.validate_options(parser, values)
            self.assertEqual(values.tls_scan, mode)

    def test_dates_and_endpoint_format(self):
        self.assertEqual(
            parse_openssl_time("Dec  1 09:30:10 2027 GMT").isoformat(), "2027-12-01T09:30:10+00:00"
        )
        cert = "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----"
        with patch(
            "checktls.certificates.run_command",
            return_value=subprocess.CompletedProcess([], 0, cert, ""),
        ) as run:
            self.assertEqual(
                CertificateClient("my-openssl").fetch_pem_certificates(
                    "2001:db8::4", 995, timeout=3
                ),
                [cert],
            )
            cmd = run.call_args.args[0]
            self.assertEqual(cmd[0], "my-openssl")
            self.assertIn("[2001:db8::4]:995", cmd)

    def test_console_without_virtual_terminal_support(self):
        with (
            patch.object(sys, "platform", "win32"),
            patch.object(sys.stdout, "isatty", return_value=False),
        ):
            self.assertFalse(runtime.terminal_supports_color())
