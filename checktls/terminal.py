"""Render width-aware plain text or color output for a terminal."""

from __future__ import annotations

import json
import os
import re
import shutil

from .assessment import STATUS_TONE
from .legend import _exit_summary, _legend, _pq_summary, _report_size, _scope, _status_counts
from .model import serialise_result
from .runtime import plain_text, terminal_supports_color


class ReportColor:
    # Four distinct status hues; no red/green gradients. Explicit ASCII
    # markers make colors redundant. Gray is reserved for unavailable/N/A.
    PALETTES = {
        "vivid": {
            "good": "1;38;2;0;230;118",  # #00E676
            "warn": "1;38;2;255;255;102",  # #FFFF66
            "bad": "1;38;2;255;64;77",  # #FF404D
            "info": "1;38;2;56;168;255",  # #38A8FF
            "unknown": "1;38;2;56;168;255",
            "muted": "38;2;183;190;200",
        },  # #B7BEC8
        "light": {
            "good": "1;38;2;0;128;55",  # #008037
            "warn": "1;38;2;0;0;0;48;2;255;255;102",  # black on #FFFF66
            "bad": "1;38;2;200;0;25",  # #C80019
            "info": "1;38;2;0;84;217",  # #0054D9
            "unknown": "1;38;2;0;84;217",
            "muted": "38;2;80;90;105",
        },  # #505A69
        "ansi": {
            "good": "1;92",
            "warn": "1;93",
            "bad": "1;91",
            "info": "1;94",
            "unknown": "1;94",
            "muted": "90",
        },
    }
    MARKERS = {"good": "+", "warn": "!", "bad": "X", "info": "i", "unknown": "?"}

    def __init__(self, mode, palette="vivid"):
        self.codes = {**self.PALETTES[palette], "heading": "1", "plain": ""}
        self.enabled = mode == "always" or (
            mode == "auto"
            and terminal_supports_color()
            and "NO_COLOR" not in os.environ
            and os.environ.get("TERM") != "dumb"
        )

    def __call__(self, value, tone="plain"):
        # Prevent terminal control sequences in server-supplied data. Keep
        # intentional newlines for multi-line cells; expand tabs to spaces.
        value = re.sub(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]", " ", str(value))
        code = self.codes[tone]
        return f"\033[{code}m{value}\033[0m" if self.enabled and code else value

    def status(self, value, tone):
        # A hyphen denotes no result / not applicable, not a failed check.
        # Keep markers even when color is disabled or output is redirected.
        value = str(value)
        marker = self.MARKERS.get(tone)
        if marker and value != "-" and value != "?":
            value = f"{marker} {value}"
        return self(value, tone)


class _Terminal:
    """Wrap and pad plain text before applying ANSI colors."""

    def __init__(self, args):
        self.color = ReportColor(args.color, args.palette)
        columns = args.width or shutil.get_terminal_size((150, 24)).columns
        self.width = max(60, min(columns, 210))

    @staticmethod
    def wrap(value, width):
        import textwrap

        return textwrap.wrap(plain_text(value), width, break_on_hyphens=False) or [""]

    def line(self, value, tone="plain"):
        for part in self.wrap(value, self.width):
            print(self.color(part, tone))

    def title(self, label):
        print()
        self.line(label, "heading")

    def row(self, values, widths, heading=False):
        import itertools

        cells, tones = [], []
        for value, size in zip(values, widths):
            if isinstance(value, tuple):
                text, tone = value
                marker = self.color.MARKERS.get(tone)
                if marker:
                    text = f"{marker} {text}"
            else:
                text, tone = value, "heading" if heading else "plain"
            cells.append(self.wrap(text, size))
            tones.append(tone)
        for parts in itertools.zip_longest(*cells, fillvalue=""):
            fields = [
                self.color(text.ljust(size) if i < len(parts) - 1 else text, tone)
                for i, (text, size, tone) in enumerate(zip(parts, widths, tones))
            ]
            print("  ".join(fields).rstrip())

    def overview(self, report):
        rows = report["endpoints"]
        layout = _overview_layout(
            rows,
            self.width,
            any(s["details"] for s in report["services"]),
            any(s["baseline"] for s in report["services"]),
        )
        for columns in layout:
            self.row(
                [title for _, title, _ in columns], [size for _, _, size in columns], heading=True
            )
        print("─" * self.width)
        for index, endpoint in enumerate(rows):
            if index and len(layout) > 1:
                print()
            for columns in layout:
                self.row(
                    [_overview_value(endpoint, key) for key, _, _ in columns],
                    [size for _, _, size in columns],
                )

    def detail(self, table):
        headers, rows = table["headers"], table["rows"]
        if not rows:
            self.line("No rows match this selection.")
            return
        self.line(table["intro"])
        widths = _detail_widths(headers, rows, self.width)
        self.row(headers, widths, heading=True)
        print("  ".join("─" * size for size in widths))
        for values in rows:
            if table["id"] == "actions":
                values = list(values)
                name = values[1][2:]
                values[1] = (name, STATUS_TONE.get(name, "info"))
            self.row(values, widths)


def _overview_value(row, key):
    if not key:
        return ""
    if key == "status":
        return row[key], STATUS_TONE[row[key]]
    if key + "_tone" in row:
        return row[key], row[key + "_tone"]
    return row[key]


def _overview_layout(rows, width, pq, baseline):
    """Keep the full IP address on one line, even on 60-column terminals."""

    def field(key, heading, limit=45):
        length = max(
            (
                len(plain_text(row[key])) + 2 * (key == "status" or key + "_tone" in row)
                for row in rows
            ),
            default=0,
        )
        return key, heading, max(len(heading), min(limit, length))

    def span(columns):
        return sum(w + 2 for _, _, w in columns) - 2

    number = field("number", "No.", 7)
    indent = ("", "", 3)
    host = field("host", "Host")
    service = field("service_type", "Service")
    address = [field("address", "IP address", 39), field("family_port", "Family:Port")]
    verdict = [field("status", "Status"), field("possible", "PQ support")]
    first = [number, host, service] + address + verdict
    layout = [first]
    if width - span(first) + host[2] < min(host[2], 16):
        first = [number, host, service] + verdict
        layout = [first, [indent] + address]
    first[1] = ("host", "Host", min(host[2], host[2] + width - span(first)))

    # Move related fields as a group. This keeps adjacent values easy to compare.
    groups = []
    if pq:
        groups.append(
            [
                field("standard", "Default", 13),
                field("identity", "Identity", 12),
                field("p256", "P-256", 16),
            ]
        )
    if baseline:
        groups.append([field("grade", "Grade"), field("life", "Left", 7)])
    action = [field("action", "Next step", 43)]
    if span(layout[-1] + action + [col for group in groups for col in group]) <= width:
        groups.append(action)
    else:
        groups.insert(0, action)
    for group in groups:
        if span(layout[-1] + group) > width:
            layout.append([indent])
        layout[-1].extend(group)
    return layout


def _detail_widths(headers, rows, width):
    """Distribute the available width evenly, capping each column at its content."""
    desired = [max(len(title), max(len(row[i]) for row in rows)) for i, title in enumerate(headers)]
    desired[0] = min(desired[0], max(4, width // 9))
    remaining = width - 2 * (len(headers) - 1)
    widths = [0] * len(headers)
    for count, i in enumerate(sorted(range(len(headers)), key=desired.__getitem__)):
        widths[i] = min(desired[i], remaining // (len(headers) - count))
        remaining -= widths[i]
    return widths


def print_security_report(report, results, pq_results, args):
    """Print the overview first. Optional technical tables follow in the requested order."""
    terminal = _Terminal(args)
    if report["demo"]:
        terminal.line("SAMPLE DATA · No servers contacted", "warn")
    terminal.line(f"SERVICE CHECK {report['version']} · {report['generated_at']}", "heading")
    terminal.line(f"{_report_size(report)} · {report['policy']}")
    terminal.title("LEGEND · ENDPOINT COUNTS")
    for status, meaning, count in _status_counts(report):
        digits = len(str(len(report["endpoints"])))
        terminal.row(
            [(status, STATUS_TONE[status]), str(count).rjust(digits), meaning],
            [9, digits, terminal.width - 13 - digits],
        )
    for name, meaning in _legend(report):
        terminal.line(f"{name} · {meaning}")
    terminal.title("1 OVERVIEW")
    terminal.overview(report)
    summary = _pq_summary(report)
    if summary:
        terminal.line(summary)
    terminal.line(_exit_summary(report), "heading")
    if not report["strict"] and any(s["status"] != "OK" for s in report["services"]):
        terminal.line("Use --strict to fail on any service status other than OK.")
    if args.details == "none":
        return
    tables = report.get("tables", [])
    if not tables:
        terminal.line("No matching details. Use --details all to show all services.")
    for index, table in enumerate(tables, 2):
        terminal.title(f"{index} {table['title'].upper()} · --tables {table['id']}")
        terminal.detail(table)
    notes = list(_scope(report))
    full = args.details == "all" and not args.tables
    clients = [
        line for line in report["clients"] if full or not line.startswith(("TLS ·", "SSH ·"))
    ]
    if clients or notes:
        terminal.title("SCOPE")
        for line in clients + notes:
            terminal.line(line)
    if args.raw_details:
        terminal.title("RAW DATA")
        originals = report.get("original_results", map(serialise_result, results))
        for result in originals:
            print(json.dumps(result, indent=2, ensure_ascii=True, default=str))
        for item in pq_results:
            print(json.dumps(item, indent=2, ensure_ascii=True))
