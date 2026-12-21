"""Offline checks for per-address web evidence, policy, and client limitations."""

import contextlib
import io
import socket
import ssl
import unittest
from unittest.mock import patch

from checktls import assessment, cli, demo, options, web


class WebPolicy(unittest.TestCase):
    def setUp(self):
        parser = options.build_parser()
        self.args = parser.parse_args(["--pqc", "off", "--tables", "http2,actions"])
        cli.validate_options(parser, self.args)
        self.assertEqual(self.args.tables, ["alpn", "actions"])
        results, _, _ = demo.example_report(self.args)
        self.result = results[0]
        self.local = self.result.local
        self.ip = self.local.addresses[0]
        self.h2 = self.local.web[self.ip][0]
        self.first, self.second = next(iter(results[2].local.web.values()))
        self.ignored = dict(
            self.second, selected="None", settings=False, head=False, status=None, http_version=""
        )

    def report(self, policy):
        self.args.http2_policy = policy
        return assessment.build_admin_report([self.result], [], self.args, [])

    def test_shutdown_includes_on_demand_and_broken_h2(self):
        broken = dict(self.h2, settings=False, status=None, error="Invalid SETTINGS")
        for attempts in ([self.first, self.second], [broken], [self.h2]):
            with self.subTest(attempts=attempts):
                self.local.web[self.ip] = attempts
                report = self.report("forbid")
                self.assertEqual(report["exit_code"], 1)
                self.assertEqual(report["endpoints"][0]["action"], "Disable HTTP/2")
        self.local.web[self.ip] = [self.first, self.ignored]
        self.assertEqual(self.report("forbid")["exit_code"], 0)

    def test_dual_stack_results_and_findings_are_address_specific(self):
        ip6 = "2001:db8::10"
        self.local.addresses.append(ip6)
        self.local.web[ip6] = [self.first, self.ignored]
        report = self.report("require")
        self.assertEqual(report["exit_code"], 1)
        self.assertIs(report["services"][0]["http2_policy_met"], False)
        a, b = report["endpoints"]
        self.assertEqual((a["address"], a["http2"], a["status"]), (self.ip, "Yes", "OK"))
        self.assertEqual(
            (b["family_port"], b["http2"], b["action"]), ("IPv6:443", "No", "Enable HTTP/2")
        )
        self.assertEqual(self.report("report")["exit_code"], 0)
        del self.local.web[ip6]
        self.assertEqual(self.report("require")["exit_code"], 1)
        self.args.one_address = True
        self.assertEqual(self.report("require")["exit_code"], 0)

    def test_alert_120_is_distinct_from_network_failure(self):
        alert = ssl.SSLError("tlsv1 alert no application protocol")
        for error, expected in [
            (alert, "No"),
            (TimeoutError(), "Unknown"),
            (ssl.SSLError("other"), "Unknown"),
        ]:
            with (
                self.subTest(error=error),
                patch.object(socket, "create_connection", side_effect=error),
            ):
                trial = web._attempt("web.example", self.ip, 443, 3, web.H2_ONLY)
                attempts = [self.first, trial]
                self.assertEqual(web.http2_result(attempts), expected)
                self.local.web[self.ip] = attempts
                self.assertEqual(self.report("forbid")["exit_code"], int(expected == "Unknown"))

    def test_missing_evidence_never_passes_an_explicit_policy(self):
        for attempts in (
            [],
            [dict(self.h2, selected="Unavailable", settings=False)],
            [dict(self.h2, verified=False)],
        ):
            self.local.web[self.ip] = attempts
            for policy in ("require", "forbid"):
                with self.subTest(attempts=attempts, policy=policy):
                    self.assertEqual(self.report(policy)["exit_code"], 1)

    def test_head_error_does_not_erase_verified_settings(self):
        self.h2.update(status=None, error="HTTP/2 HEAD stream reset")
        report = self.report("require")
        self.assertEqual(report["exit_code"], 0)
        self.assertEqual(report["endpoints"][0]["http2"], "Yes")
        self.assertEqual(report["services"][0]["issues"][0]["code"], "H2_HEAD")
        self.args.strict = True
        self.assertEqual(self.report("require")["exit_code"], 1)

    def test_http2_policy_requires_a_live_web_target(self):
        for flags in (
            ["--no-http"],
            ["--pqc-only"],
            ["--services", "pop3s,ssh"],
            ["--forbid-http2"],
        ):
            with (
                self.subTest(flags=flags),
                contextlib.redirect_stderr(io.StringIO()),
                patch.object(cli, "read_clients", side_effect=AssertionError),
                self.assertRaises(SystemExit) as e,
            ):
                cli.main(["--require-http2", *flags, "web.example"])
            self.assertEqual(e.exception.code, 2)


class ClientTests(unittest.TestCase):
    def test_missing_local_alpn_does_not_claim_a_server_refusal(self):
        with (
            patch.object(ssl, "HAS_ALPN", False),
            patch.object(
                web,
                "_attempt",
                return_value={"selected": "Unavailable", "verified": True, "offered": []},
            ) as probe,
        ):
            result = web.probe_web("web.example", "192.0.2.1", 443, 3)
            probe.assert_called_once_with("web.example", "192.0.2.1", 443, 3, ())
            self.assertEqual(web.http2_result(result), "Unknown")

    def test_connect_to_ipv6_but_verify_the_hostname_before_sending_data(self):
        with (
            patch.object(web, "alpn_available", return_value=True),
            patch.object(ssl, "create_default_context") as context,
            patch.object(socket, "create_connection") as dial,
            patch.object(web, "_http1") as h1,
            patch.object(web, "check_h2") as h2,
        ):
            handshake = context.return_value.wrap_socket
            handshake.side_effect = ssl.SSLCertVerificationError("untrusted")
            result = web.probe_web("web.example", "2001:db8::a", 8443, 3)
            dial.assert_called_once_with(("2001:db8::a", 8443), timeout=3)
            self.assertEqual(handshake.call_args.kwargs["server_hostname"], "web.example")
            self.assertEqual(web.http2_result(result), "Unknown")
            h1.assert_not_called()
            h2.assert_not_called()
        self.assertEqual(web._authority("2001:db8::a", 8443), "[2001:db8::a]:8443")
