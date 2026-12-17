"""Exercise service selection and report wiring without connecting to any host."""

import contextlib
import io
import json
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from checktls import cli as scan
from checktls import model

HOST = "example.invalid"
IP = "192.0.2.5"
STANDARD = {("TLS", "HTTPS", 443), ("TLS", "POP3S", 995), ("SSH", "SSH", 22)}


class Services(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.out = Path(stack.enter_context(tempfile.TemporaryDirectory())) / "scan.json"
        for obj, func in [
            (subprocess, "run"),
            (scan, "provision_testssl"),
            (socket, "getaddrinfo"),
            (socket, "create_connection"),
        ]:
            stack.enter_context(patch.object(obj, func, side_effect=AssertionError(func)))
        self.clients = stack.enter_context(
            patch.object(scan, "read_clients", return_value=({}, []))
        )
        self.probe = stack.enter_context(
            patch.object(scan, "pq_scan_endpoint", side_effect=self.fake_pq)
        )
        self.baseline = stack.enter_context(
            patch.object(scan, "check_local", side_effect=self.fake_local)
        )

    @staticmethod
    def fake_pq(protocol, host, port, args, capabilities):
        # Return the same IP for all services so grouping by host or IP alone fails.
        _, samples, _ = scan.example_report(args)
        result = next(row for row in samples if row["protocol"] == protocol and row["passed"])
        result.update(host=host, port=port, address=IP)
        result.pop("service_type", None)
        return [result]

    @staticmethod
    def fake_local(host, port, **kwargs):
        return model.LocalResult(
            host,
            port,
            dns=True,
            tcp=True,
            verified=True,
            date_valid=True,
            http_detected=(port == 443),
            addresses=[IP],
            days_left=60,
            revocation=model.RevocationResult(status="GOOD"),
        )

    def invoke(self, services, *flags, hosts=(HOST,)):
        argv = [
            "check",
            "--services",
            services,
            "--tls-scan",
            "off",
            "--no-color",
            "--json",
            str(self.out),
            *flags,
            *hosts,
        ]
        with patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()):
            return scan.main()

    def check_targets(self, services, *flags, expected=STANDARD, hosts=(HOST,)):
        code = self.invoke(services, *flags, hosts=hosts)
        admin = json.loads(self.out.read_text(encoding="utf-8"))["admin"]
        self.assertEqual(code, admin["exit_code"])
        expected_rows = {
            (h, protocol, kind, port) for h in hosts for protocol, kind, port in expected
        }
        expected_calls = [(protocol, h, port) for h, protocol, _, port in expected_rows]
        self.assertCountEqual([c.args[:3] for c in self.probe.call_args_list], expected_calls)
        self.assertEqual(len(admin["services"]), len(expected_rows))
        endpoints = admin["endpoints"]
        self.assertCountEqual(
            [(r["host"], r["protocol"], r["service_type"], r["port"]) for r in endpoints],
            expected_rows,
        )
        self.assertCountEqual([r["number"] for r in endpoints], range(1, 1 + len(expected_rows)))
        for row in endpoints:
            service = admin["services"][row["number"] - 1]
            for key in ("protocol", "host", "port", "status", "possible"):
                self.assertEqual(row[key], service[key])
            self.assertEqual(row["address"], IP)
            self.assertEqual(row["family_port"], "IPv4:" + str(row["port"]))

    def test_explicit_ports_skip_http_for_mail(self):
        self.check_targets("https:443,pop3s:995,ssh:22")
        self.assertCountEqual(
            [c.args[:2] for c in self.baseline.call_args_list], [(HOST, 443), (HOST, 995)]
        )
        calls = {c.args[1]: c.kwargs for c in self.baseline.call_args_list}
        self.assertTrue(calls[995]["skip_http"])
        self.assertFalse(calls[443].get("skip_http", False))

    def test_named_defaults_for_each_host(self):
        self.check_targets(
            "https,pop3s,ssh", "--pqc-only", "--sort", "attention", hosts=(HOST, "other.invalid")
        )
        self.baseline.assert_not_called()

    def test_duplicate_entries_probe_once(self):
        self.check_targets("HTTPS,https:443,pop3s:995,pop3s,ssh,SSH:22", "--pqc-only")

    def test_custom_ports_and_multiple_tls_services(self):
        self.check_targets(
            "https:8443,pop3s:9995,ssh:2222,tls:9443",
            "--pqc-only",
            expected={
                ("TLS", "HTTPS", 8443),
                ("TLS", "POP3S", 9995),
                ("SSH", "SSH", 2222),
                ("TLS", "TLS", 9443),
            },
        )

    def assert_invalid(self, services, *flags):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
            self.invoke(services, *flags)
        self.assertEqual(exc.exception.code, 2)
        self.clients.assert_not_called()
        self.probe.assert_not_called()
        self.baseline.assert_not_called()
        self.assertFalse(self.out.exists())

    def test_bad_service_or_port(self):
        for names in (
            "https:0",
            "pop3s:65536",
            "ssh:-2",
            "https:abc",
            "ssh:22:23",
            "unknown:123",
            "tls",
            "https,ssh:443",
            "https,pop3s:443",
        ):
            with self.subTest(names=names):
                self.assert_invalid(names)

    def test_conflicting_options(self):
        for flags in [
            ("--ssh",),
            ("--ssh-only",),
            ("--ssh-host", HOST),
            ("--port", "443"),
            ("-p", "9443"),
            ("--ssh-port", "22"),
            ("--no-http",),
            ("--http-mode", "auto"),
            ("--pqc", "off"),
        ]:
            with self.subTest(flags=flags):
                self.assert_invalid("https,pop3s,ssh", *flags)


if __name__ == "__main__":
    unittest.main()
