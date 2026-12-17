"""Offline regression checks for the shared legend and address-level navigation."""

import contextlib
import copy
import io
import re
import tempfile
import unittest
from pathlib import Path

from checktls import (
    assessment,
    demo,
    html_report,
    options,
    tables,
    terminal,
)


class EndpointDisplay(unittest.TestCase):
    def setUp(self):
        parser = options.build_parser()
        self.args = parser.parse_args(["--demo", "--no-color", "--tables", "pq"])
        tables.selected_tables(self.args, parser)
        _, probes, _ = demo.example_report(self.args)
        self.ipv6 = "2001:0db8:0123:4567:89ab:cdef:0123:4567"
        second = copy.deepcopy(probes[0])
        second["address"] = self.ipv6
        self.rows = [probes[0], second]
        self.report = assessment.build_admin_report([], self.rows, self.args, [])

    def test_narrow_terminal_keeps_full_address(self):
        for width in (60, 80, 100, 120, 160):
            self.args.width = width
            stream = io.StringIO()
            with contextlib.redirect_stdout(stream):
                terminal.print_security_report(self.report, [], self.rows, self.args)
            text = stream.getvalue()
            self.assertLessEqual(max(map(len, text.splitlines())), width)
            overview = text.split("OVERVIEW")[1].split("--tables")[0]
            self.assertIn(self.ipv6, overview)
            self.assertIn("IPv6:443", overview)
            self.assertIn("IPv4:443", overview)

    def test_html_links_back_to_matching_address(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.html"
            html_report.write_admin_html(path, self.report)
            page = path.read_text(encoding="utf-8")
        self.assertIn("TLS Service Report", page)
        self.assertNotIn("SSH Service Report", page)
        row = re.search(r'<tr id="endpoint-2".*?</tr>', page, re.S).group()
        target = re.search(r'href="#([^"]+)"', row).group(1)
        detail = re.search(r'<tr id="' + re.escape(target) + '".*?</tr>', page, re.S).group()
        self.assertIn(self.ipv6, detail)
        self.assertIn('href="#endpoint-2"', detail)
