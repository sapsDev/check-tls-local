"""Regression tests for service-level revocation in both offline renderers."""

import contextlib
import io
import re
import tempfile
import unittest
from pathlib import Path

from checktls import assessment, baseline, demo, html_report, options, tables, terminal
from checktls.model import RevocationResult


class RevocationDisplay(unittest.TestCase):
    def setUp(self):
        parser = options.build_parser()
        self.args = parser.parse_args(["--pqc", "off", "--tables", "revocation", "--no-color"])
        tables.selected_tables(self.args, parser)
        results, _, _ = demo.example_report(self.args)
        local = results[0].local
        local.addresses.append("2001:db8::10")
        local.revocation = RevocationResult(
            status="REVOKED",
            checks={
                "stapling": [RevocationResult(status="ABSENT", available=False)],
                "ocsp": [
                    RevocationResult(
                        status="GOOD", available=True, uri="http://ocsp.example/<script>"
                    )
                ],
                "crl": [
                    RevocationResult(
                        status="REVOKED", available=True, uri="http://crl.example/ca.crl"
                    )
                ],
            },
        )
        self.results = [baseline.evaluate_host(local, None, self.args)]
        self.report = assessment.build_admin_report(self.results, [], self.args, [])

    def test_links_follow_decisive_method_across_addresses(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            html_report.write_admin_html(path, self.report)
            page = path.read_text(encoding="utf-8")
        self.assertIn("Online Certificate Status Protocol", page)
        self.assertIn("Certificate Revocation List", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("<script", page)
        self.assertNotIn('href="http', page)
        self.assertEqual(page.count('data-heading="Method"'), 3)
        target = re.findall(r'data-heading="Revocation"><a href="#([^"]+)"', page)
        self.assertEqual(len(target), 2)
        self.assertEqual(target[0], target[1])
        row = re.search(f'<tr id="{target[0]}".*?</tr>', page, re.S).group()
        self.assertIn("CRL", row)
        self.assertIn('class="mark bad"', row)
        self.assertIn("Revoked", row)
        self.assertIn('href="#endpoint-1"', row)

    def test_plain_text_retains_status_markers_at_narrow_and_wide_widths(self):
        for width in (60, 244):
            self.args.width = width
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                terminal.print_security_report(self.report, self.results, [], self.args)
            text = output.getvalue()
            self.assertLessEqual(max(map(len, text.splitlines())), width)
            self.assertIn("OCSP stapling", text)
            self.assertIn("Direct OCSP", text)
            self.assertIn("+ Good", text)
            self.assertIn("X Revoked", text)
            self.assertIn("Absent", text)
            self.assertNotIn("! Absent", text)
            self.assertNotIn("X Absent", text)
