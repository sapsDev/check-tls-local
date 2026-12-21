"""Render width-aware plain text or color output for a terminal."""

from __future__ import annotations

import json
import os
import re
import shutil

from .assessment import STATUS_TONE
from .legend import (
    _exit_summary,
    _legend,
    _pq_summary,
    _report_size,
    _revocation_tone,
    _scope,
    _status_counts,
    _version,
)
from .model import serialise_result
from .runtime import plain_text, terminal_supports_color
from .web import web_tone

_PAIRS = {"pq_works": "PQ exchange", "free_works": "Without P-256", "alpn": "Web connection"}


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
        self.width = max(60, min(columns, 320))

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

    def row(self, values, widths, heading=False, gap=2, markers=True):
        import itertools

        cells, tones = [], []
        for value, size in zip(values, widths):
            if isinstance(value, tuple):
                text, tone = value
                marker = self.color.MARKERS.get(tone) if markers else None
                if marker:
                    text = f"{marker} {text}"
            else:
                text, tone = value, "heading" if heading else "plain"
            cells.append(self.wrap(text, size))
            tones.append(tone)
        if heading:
            height = max(map(len, cells))
            cells = [[""] * (height - len(lines)) + lines for lines in cells]
        for parts in itertools.zip_longest(*cells, fillvalue=""):
            fields = [
                self.color(text.ljust(size) if i < len(parts) - 1 else text, tone)
                for i, (text, size, tone) in enumerate(zip(parts, widths, tones))
            ]
            print((" " * gap).join(fields).rstrip())

    def overview(self, report):
        rows = report["endpoints"]
        layout, gap = _overview_layout(
            rows,
            self.width,
            any(s["details"] for s in report["services"]),
            any(s["baseline"] for s in report["services"]),
        )
        for columns in layout:
            labels = {key: (name, 2) for key, name in _PAIRS.items()}
            keys = [k for k, _, _ in columns]
            if "negotiated_protocol" in keys and "auto_exchange" in keys:
                labels["negotiated_protocol"] = (
                    "Automatic connection",
                    3 if "identity" in keys else 2,
                )
            if any(k in labels for k in keys):
                line = ""
                offset = 0
                for i, (key, _, width) in enumerate(columns):
                    if key in labels:
                        title, count = labels[key]
                        size = sum(c[2] for c in columns[i : i + count]) + gap * (count - 1)
                        line = line.ljust(offset) + title.center(size)
                    offset += width + gap
                print(self.color(line.rstrip(), "heading"))
            self.row(
                [title for _, title, _ in columns],
                [size for _, _, size in columns],
                heading=True,
                gap=gap,
            )
        print("─" * self.width)
        for index, endpoint in enumerate(rows):
            if index and len(layout) > 1:
                print()
            for columns in layout:
                self.row(
                    [_overview_value(endpoint, key) for key, _, _ in columns],
                    [size for _, _, size in columns],
                    gap=gap,
                )

    def detail(self, table):
        headers, rows = table["headers"], table["rows"]
        if not rows:
            self.line("No rows match this selection.")
            return
        self.line(table["intro"])
        result = headers.index("Result") if table["id"] == "revocation" else None
        markers = table["id"] in ("actions", "revocation")
        # On narrow screens use labels instead of splitting technical terms into fragments.
        min_width = 120 if result is not None else 10 * len(headers)
        narrow = self.width < min_width and len(headers) > 5
        if narrow:
            label_width = min(27, self.width // 3)
            widths = [label_width, self.width - label_width - 2]
        else:
            widths = _detail_widths(headers, rows, self.width, result)
            self.row(headers, widths, heading=True)
            print("  ".join("─" * size for size in widths))
        for values in rows:
            if table["id"] == "actions":
                values = list(values)
                name = values[4][2:]
                values[4] = (name, STATUS_TONE.get(name, "info"))
            elif table["id"] == "alpn":
                values = list(values)
                column = headers.index("HTTP/2")
                values[column] = (values[column], web_tone(values[column]))
            elif result is not None:
                values = list(values)
                values[result] = (values[result], _revocation_tone(values[result], method=True))
            elif table["id"] in (
                "routes",
                "baseline",
                "groups",
                "ssh-groups",
                "p256",
                "validity",
                "pq",
                "identity",
                "probes",
            ):
                values = [
                    (v, _revocation_tone(v))
                    if headers[i] == "Revocation"
                    else self.detail_cell(v, i, table["id"])
                    for i, v in enumerate(values)
                ]
            if narrow:
                print("─" * self.width)
                for name, value in zip(headers, values):
                    self.row([name, value], widths, markers=markers)
            else:
                self.row(values, widths, markers=markers)

    @staticmethod
    def detail_cell(value, index, table):
        start = 3 if table == "validity" else 4
        if index < start:
            return value
        if (
            table == "p256"
            and 4 <= index <= 8
            and value in ("Extra test", "Passed", "Auto", "Yes", "Verified path")
        ):
            return (value, "info" if value in ("Passed", "Extra test") else "warn")
        if table == "routes" and value in ("Yes", "No", "Failed"):
            return (value, "good" if value == "Yes" else "warn")
        if value in ("Reply", "Passed", "Auto", "Automatic", "Verified", "Connected", "Valid"):
            return (value, "good")
        if value in (
            "Error",
            "Expired",
            "Revoked",
            "Renew now",
            "Replace now",
            "Failed",
            "Not yet valid",
        ):
            return (value, "bad")
        if value.startswith(("Alert ", "Failed (")) or value in (
            "Check schedule",
            "None worked",
            "Test only",
        ):
            return (value, "warn")
        if value in (
            "No reply",
            "Unknown",
            "Inconclusive",
            "Timeout",
            "Not tested",
            "Offered",
            "Unavailable",
        ):
            return (value, "unknown")
        return value


def _overview_value(row, key):
    if not key:
        return ""
    if key == "status":
        return ("REVIEW" if row[key] == "PLAN" else row[key]), STATUS_TONE[row[key]]
    if key + "_tone" in row:
        return row[key], row[key + "_tone"]
    return row[key]


def _overview_layout(rows, width, pq, baseline):
    """Keep the full IP address on one line, even on 60-column terminals."""

    def content_width(key):
        return max(
            (
                len(plain_text(row[key])) + 2 * (key == "status" or key + "_tone" in row)
                for row in rows
            ),
            default=0,
        )

    def field(key, heading, limit=45):
        return key, heading, max(len(heading), min(limit, content_width(key)))

    def pair(key, title, other, other_title):
        # Leave room for the group label even with only one space between cells.
        left, right = field(key, title), field(other, other_title)
        width = max(left[2], len(_PAIRS[key]) - right[2] - 1)
        return [(key, title, width), right]

    def span(columns, gap=2):
        return sum(w + gap for _, _, w in columns) - gap

    number = field("number", "No.", 7)
    indent = ("", "", 3)
    host = field("host", "Host")
    service = field("service_type", "Service")
    address = [field("address", "IP address", 39), field("family_port", "Family:Port")]
    verdict = [field("status", "Status")]
    groups = []
    if baseline:
        groups.append([field("tls_baseline", "TLS baseline")])
    if any(row.get("revocation_checked") for row in rows):
        groups.append([field("revocation", "Revocation")])
    if pq:
        groups += [
            [
                field("negotiated_protocol", "Protocol"),
                field("auto_exchange", "Negotiated key exchange"),
            ],
            [field("identity", "Server identity")],
            pair("pq_works", "Works", "pq_auto", "Auto"),
        ]
        if any(row["protocol"] == "TLS" for row in rows):
            groups.append(pair("free_works", "Works", "free_auto", "Auto"))
    if any(row.get("web_checked") for row in rows):
        groups.append(pair("alpn", "ALPN", "http2", "HTTP/2"))
    if baseline:
        cert = [field("life", "Expires in")]
        if any(row["grade"] not in ("–", "-") for row in rows):
            cert.insert(0, field("grade", "TLS grade"))
        groups.append(cert)
    groups.append([field("action", "Next step", 43)])
    first = [number, host, service] + address + verdict
    cols = first + [col for group in groups for col in group]
    # Preserve a single physical row on wide terminals, even with long headings.
    # Prefer wrapping headings over wrapping measured values.
    if span(cols) <= width:
        return [cols], 2
    if span(cols, 1) <= width:
        return [cols], 1
    compact = []
    for key, title, size in cols:
        if key == "number":
            title = "#"
        elif key == "family_port":
            title = "Family / Port"
        elif key == "life":
            title = "Days left"
        longest_word = max(map(len, title.split()))
        if key == "auto_exchange":
            longest_word = len("key exchange")
        elif key in _PAIRS:
            longest_word = size
        compact.append((key, title, min(size, max(longest_word, content_width(key)))))
    for gap in (2, 1):
        extra = width - span(compact, gap)
        if extra >= 0:
            # Give spare space to multi-line headings, starting with the most ambiguous.
            for key in (
                "auto_exchange",
                "identity",
                "tls_baseline",
                "life",
                "grade",
            ):
                for i, (k, title, size) in enumerate(compact):
                    if k != key:
                        continue
                    for length in (len(title), len(title.rsplit(" ", 1)[0])):
                        if 0 < length - size <= extra:
                            extra -= length - size
                            compact[i] = (key, title, length)
                            break
            return [compact], gap

    layout = [first]
    if width - span(first) + host[2] < min(host[2], 16):
        first = [number, host, service] + verdict
        layout = [first, [indent] + address]
    first[1] = ("host", "Host", min(host[2], host[2] + width - span(first)))
    for group in groups:
        if span(layout[-1] + group) > width:
            layout.append([indent])
        for column in group:
            if span(layout[-1] + [column]) > width:
                layout.append([indent])
            layout[-1].append(column)
    return layout, 2


def _detail_widths(headers, rows, width, marker_column=None):
    """Distribute the available width evenly, capping each column at its content."""
    measured = [
        max(len(row[i]) for row in rows) + (2 if i == marker_column else 0)
        for i in range(len(headers))
    ]
    desired = [max(len(title), measured[i]) for i, title in enumerate(headers)]
    desired[0] = min(desired[0], max(4, width // 9))
    remaining = width - 2 * (len(headers) - 1)
    # Wrap headings first. This keeps full hostnames and IP addresses together.
    if sum(desired) > remaining:
        for i in sorted(range(len(headers)), key=lambda i: len(headers[i]), reverse=True):
            minimum = max(max(map(len, headers[i].split())), measured[i])
            if minimum < desired[i]:
                desired[i] = max(minimum, desired[i] - (sum(desired) - remaining))
            if sum(desired) <= remaining:
                break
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
    terminal.line(f"SERVICE CHECK {_version(report)} · {report['generated_at']}", "heading")
    terminal.line(f"{_report_size(report)} · {report['policy']}")
    if report.get("readiness") and (report.get("saved") or not args.progress):
        terminal.title("ORIGINAL SCANNER" if report.get("saved") else "LOCAL CLIENT CHECKS")
        for item in report["readiness"]:
            tone = {"READY": "good", "INFO": "info", "LIMITED": "warn", "UNAVAILABLE": "bad"}[
                item["status"]
            ]
            terminal.row(
                [
                    (item["status"], tone),
                    item["name"],
                    " ".join(filter(None, [item["detail"], item["action"]])),
                ],
                [13, 18, terminal.width - 35],
            )
    elif report.get("saved") and not report.get("readiness"):
        terminal.title("ORIGINAL SCANNER · No readiness check recorded")
        for line in report.get("clients", []):
            terminal.line(line)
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
    if tables:
        sections = " · ".join(f"{i} {t['id']} ({len(t['rows'])})" for i, t in enumerate(tables, 2))
        terminal.title("DETAIL TABLES · Section, --tables name and row count")
        terminal.line(sections)
    for index, table in enumerate(tables, 2):
        terminal.title(f"{index} {table['title'].upper()} · --tables {table['id']}")
        terminal.detail(table)
    notes = list(_scope(report))
    full = args.details == "all" and not args.tables
    clients = (
        [line for line in report["clients"] if full or not line.startswith(("TLS ·", "SSH ·"))]
        if not report.get("readiness") and not report.get("saved")
        else []
    )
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
