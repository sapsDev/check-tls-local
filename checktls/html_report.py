"""Generate a self-contained HTML report with escaped, untrusted input."""

from __future__ import annotations

from .assessment import STATUS_TONE
from .legend import (
    _exit_summary,
    _legend,
    _pq_summary,
    _report_size,
    _scope,
    _status_counts,
    _version,
)
from .runtime import plain_text, save_private_report

_REPORT_CSS = """
*{box-sizing:border-box}
:root{--ink:#10213a;--muted:#42556f;--line:#cdd8e6;--paper:#fff;--pale:#f1f5fb;--link:#004ebd}
body{margin:0;color:var(--ink);background:var(--pale);font:15px/1.48 system-ui,-apple-system,sans-serif}
main,header>div,footer{width:min(97%,1750px);margin:auto;padding:0 18px}
header{color:white;background:#0e213d;padding:24px 0 26px;border-top:5px solid #38a8ff}
.meta,.sectionhead,summary{display:flex;align-items:center;flex-wrap:wrap;gap:.7rem 1.5rem}
.meta,.sectionhead{justify-content:space-between}
.meta{font:14px/1.5 ui-monospace,monospace;color:#cfe8ff}
.demo{display:inline-block;background:#ffff66;color:#172234;font-weight:800;padding:3px 9px;border-radius:4px}
h1,h2,h3,p,dl,dd{margin:0}
h1{font-size:clamp(25px,3vw,38px);line-height:1.15;letter-spacing:-.025em;margin:16px 0 9px}
h2{font-size:21px;letter-spacing:-.015em}
h3{font-size:16px;margin:18px 0 6px}
a{color:var(--link);text-decoration-thickness:1px;text-underline-offset:3px}
a:hover{color:var(--ink)}
a:focus-visible,summary:focus-visible{outline:3px solid #0872eb;outline-offset:2px}
code,.clients{font:14px/1.45 ui-monospace,'SFMono-Regular',Consolas,monospace}
a,code,dd,.clients,li,td,th,summary,p{overflow-wrap:anywhere}
section{margin:26px 0;scroll-margin-top:12px}
.sectionhead{margin-bottom:12px}
.sectionhead span,footer,.small{color:var(--muted);font-size:14px}
.label{display:inline-flex;align-items:baseline;gap:6px}
.mark{display:inline-grid;place-items:center;font:bold 15px/1 ui-monospace,monospace;width:20px;height:20px;border-radius:4px;color:#0a1424;flex:none}
.good{background:#00e676}.warn{background:#ffff66}.bad{background:#ff4755}
.unknown,.info{background:#38a8ff}.muted{background:#dbe4ef}
.legend,.panel,table{border:1px solid var(--line);background:white;border-radius:9px}
.legend{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;margin-bottom:14px;padding:15px 18px}
.legend{margin-top:12px}.legend dt{font-weight:700;margin:0 0 3px}
.legend dd{color:var(--muted);font-size:14px}
table{margin:12px 0;width:100%;border-spacing:0;table-layout:fixed;overflow:hidden;font-size:14px}
th,td{text-align:left;vertical-align:top;padding:13px 10px}
thead th{background:#dfe9f6;font-size:13px;vertical-align:bottom}
.overview thead th:first-child{width:3.5%}
.overview thead th:nth-child(2){width:15%}
.overview thead th:nth-child(3){width:6%}
.overview thead th:nth-child(4){width:10%}
.overview thead th:nth-child(5){width:7%}
.overview thead th:nth-child(8){width:9%}
.overview thead th:last-child{width:9%}
.overview th,.overview td{padding:12px 6px}
.overview code{font-size:13px}
.number{font:600 13px/1.4 ui-monospace,monospace;color:var(--muted)}
.overview .small{font-size:13px;margin-top:3px}
nav{display:flex;gap:7px;flex-wrap:wrap;margin:12px 0 16px}
nav a{display:inline-block;padding:6px 12px;border-radius:20px;border:1px solid #9abce5;background:#fff;font-size:14px;text-decoration:none;font-weight:600}
nav a:hover{background:#dfefff}
.matrix thead th:first-child{width:4.5rem}
.matrix td{white-space:pre-line}
@media screen and (min-width:1301px) {
.matrix{table-layout:auto}
.matrix td:nth-child(2){max-width:17rem}
.matrix td:nth-child(3){max-width:19rem}
.overview thead th:nth-child(2){width:13%}
.overview thead th:nth-child(9){width:7.5%}
.overview thead th:nth-child(10){width:7.5%}
.overview thead th:nth-child(11){width:5%}
.overview thead th:nth-child(12){width:7.5%}
.overview thead th:nth-child(13){width:7.5%}
}

tbody tr:nth-child(even):not(:target):not(:hover){background:#f7fafe}
.matrix tr:target th{box-shadow:inset 4px 0 #0872eb}
.matrix td,.matrix th{padding:11px 9px}
.intro{color:var(--muted);font-size:14px;margin-bottom:12px}
tbody th,td{border-top:1px solid var(--line)}
tbody tr:hover,tbody tr:target{background:#e6f1ff}
tbody tr{scroll-margin-top:60px}
tbody th a{display:block}
.panel{margin:12px 0}
.panel:target{outline:3px solid #0872eb;scroll-margin-top:14px}
summary{list-style:none;cursor:pointer;font-weight:700;padding:14px 18px;gap:9px 16px}
summary::-webkit-details-marker{display:none}
summary::before{content:'+';color:var(--link);font:700 19px/1 monospace}
details[open]>summary::before{content:'−'}
tbody th code{font-weight:700}
summary .small{margin-left:auto}
.content{padding:0 18px 15px}
.back{display:inline-block;margin-top:15px;font-size:14px}
ul{padding-left:20px;margin:7px 0}
li+li{margin-top:5px}
footer{padding-bottom:24px}
@media screen and (min-width:1301px) and (max-width:1480px){
.overview{font-size:13px}
.overview .mark{width:17px;height:17px;font-size:13px}
.overview th,.overview td{padding:12px 4px}
}
@media screen and (max-width:1300px){
.overview th,.overview td{padding:9px 14px}
tbody th::before{content:"No. ";color:var(--muted)}
.legend{grid-template-columns:repeat(2,minmax(0,1fr))}
tbody th a{display:inline}
table,tbody,tr,th,td{display:block}
table{background:none;border:0}
thead{position:absolute;clip-path:inset(50%);height:1px;width:1px;overflow:hidden}
tbody{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}
tr{border:1px solid var(--line);border-radius:8px;background:white}
th,td{padding:9px 14px}
tbody th{border:none}
td{display:grid;grid-template-columns:8rem minmax(0,1fr)}
td::before{content:attr(data-heading);font-weight:600;color:var(--muted)}
}
@media screen and (max-width:720px){
main,header>div,footer{width:100%;padding-left:14px;padding-right:14px}
tbody{grid-template-columns:minmax(0,1fr)}
.legend{gap:12px;padding:12px}
summary{display:grid;grid-template-columns:18px minmax(0,1fr);padding:13px;gap:7px}
summary .small{grid-column:2;margin-left:0}
.content{padding:0 12px 14px}
td{grid-template-columns:7rem minmax(0,1fr)}
}
@media screen and (max-width:460px){.legend{grid-template-columns:minmax(0,1fr)}}
@page{size:A4 landscape;margin:12mm}
@media print{
header{background:white;color:#111;padding:0 0 8px;border:0}
body,.meta,.demo,.sectionhead span{background:white;color:#111;font-size:10pt}
main,header>div,footer{width:100%;padding:0}
h1{font-size:19pt}h2{font-size:14pt}
th,td,thead th,.intro,code,table,.legend dd,.small,.number{font-size:9pt}
th,td,.matrix td,.matrix th,.overview th,.overview td{padding:4px}
.overview,.overview code,.overview .small,.overview th,.overview td,.number{font-size:8pt}
.overview .mark{width:13px;height:13px;font-size:8pt}
.overview .label{gap:3px}
.matrix thead th:first-child{width:2.7rem}
section{margin:12px 0}
a{color:inherit;text-decoration:none}
.mark{border:1px solid #111;print-color-adjust:exact;-webkit-print-color-adjust:exact}
nav,.back,summary::before{display:none}
details::details-content{display:block;content-visibility:visible}
summary,h2,h3,.sectionhead{break-after:avoid}
tr{break-inside:avoid}
.panel,table{overflow:visible}
}
"""


def _html(value):
    """Never treat hostnames, certificate fields or diagnostics as markup."""
    from html import escape

    return escape(plain_text(value))


def _badge(tone, title):
    marks = {"good": "+", "bad": "×", "warn": "!", "unknown": "?", "info": "i", "muted": "–"}
    if tone not in marks:
        tone = "muted"
    return (
        f'<span class="label"><b class="mark {tone}">{marks[tone]}</b>'
        f"<span>{_html(title)}</span></span>"
    )


def _html_table(kind, title, headers):
    yield f'<table class="{kind}" aria-label="{_html(title)}"><thead><tr>'
    for name in headers:
        yield f'<th scope="col">{_html(name)}</th>'
    yield "</tr></thead><tbody>"


def _html_links(report):
    """Stable numeric anchors. Link back to the specific address when available."""
    first = {}
    for i, row in enumerate(report["endpoints"], 1):
        key = str(row["number"])
        first.setdefault((key, ""), f"endpoint-{i}")
        first[key, row["address"]] = f"endpoint-{i}"
    targets = {}
    for j, table in enumerate(report.get("tables", []), 1):
        for k, row in enumerate(table["rows"], 1):
            for number in row[0].split(", "):
                address = row[1] if (number, row[1]) in first else ""
                targets.setdefault((number, address), f"measurement-{j}-{k}")
    return first, targets


def _html_host(row, targets):
    number = str(row["number"])
    host = f"<code>{_html(row['host'])}</code>"
    link = targets.get((number, row["address"])) or targets.get((number, ""))
    if link:
        host = f'<a href="#{link}">{host}</a>'
    extra = []
    if row["grade"] not in ("–", "-"):
        extra.append("TLS grade " + _html(row["grade"]))
    if row["life"] != "–":
        days = _html(row["life"]).removesuffix("d")
        unit = "day" if days in ("1", "-1") else "days"
        extra.append(
            f"Expired {days[1:]} {unit} ago" if days.startswith("-") else f"{days} {unit} left"
        )
    if extra:
        host += '<br><span class="small">' + " · ".join(extra) + "</span>"
    return f"<span>{host}</span>"


def _html_overview(report, targets):
    columns = []
    if any(service["baseline"] for service in report["services"]):
        columns.append(("tls_baseline", "TLS baseline"))
    if any(service["details"] for service in report["services"]):
        columns.extend(
            [
                ("negotiated_protocol", "Protocol"),
                ("auto_exchange", "Negotiated key exchange"),
                ("identity", "Server identity"),
                ("pq_result", "PQ result"),
                ("pq_trials", "PQ tests passed"),
                ("p256_exchange", "P-256 exchange"),
                ("p256_keys", "P-256 keys"),
            ]
        )
    headers = ["No.", "Host", "Service", "IP address", "Family:Port", "Status"]
    headers.extend(name for _, name in columns)
    headers.append("Next step")
    yield from _html_table("overview", "Results by endpoint", headers)
    for i, row in enumerate(report["endpoints"], 1):
        number = int(row["number"])
        yield f'<tr id="endpoint-{i}"><th scope="row"><span class="number">{number}</span></th>'
        address = f"<code>{_html(row['address'])}</code>"
        if row["address_scope"] == "dns":
            address += '<span class="small"> · DNS only</span>'
        cells = [
            _html_host(row, targets),
            _html(row["service_type"]),
            f"<span>{address}</span>",
            f"<code>{_html(row['family_port'])}</code>",
            _badge(STATUS_TONE[row["status"]], row["status"]),
        ]
        cells.extend(
            _badge(row[key + "_tone"], row[key]) if key + "_tone" in row else _html(row[key])
            for key, _ in columns
        )
        cells.append(_html(row["action"]))
        for name, cell in zip(headers[1:], cells):
            yield f'<td data-heading="{name}">{cell}</td>'
        yield "</tr>"
    yield "</tbody></table>"


def _html_details(tables, first):
    for j, table in enumerate(tables, 1):
        rows = table["rows"]
        count = len(rows)
        yield (
            f'<details class="panel" id="table-{j}" open><summary>'
            f'<span>{_html(table["title"])}</span><span class="small">{count} {"row" if count == 1 else "rows"}</span>'
            '</summary><div class="content">'
        )
        if rows:
            yield f'<p class="intro">{_html(table["intro"])}</p>'
            yield from _html_table("matrix", table["title"], table["headers"])
            for k, row in enumerate(rows, 1):
                links = []
                for number in row[0].split(", "):
                    target = first.get((number, row[1])) or first.get((number, ""))
                    label = _html(number)
                    links.append(f'<a href="#{target}">{label}</a>' if target else label)
                yield f'<tr id="measurement-{j}-{k}"><th scope="row">{", ".join(links)}</th>'
                for name, value in zip(table["headers"][1:], row[1:]):
                    yield f'<td data-heading="{_html(name)}"><span>{_html(value)}</span></td>'
                yield "</tr>"
            yield "</tbody></table>"
        else:
            yield "<p>No rows match this selection.</p>"
        yield '<a class="back" href="#overview">↑ Back to overview</a></div></details>'


def write_admin_html(path, report):
    """Produce an offline report with no scripts or external resources."""
    first, targets = _html_links(report)
    tables = report.get("tables", [])
    stamp = _html(report["generated_at"]).replace("T", " ").replace("+00:00", " UTC")
    protocols = {s["protocol"] for s in report["services"]}
    title = " and ".join(p for p in ("TLS", "SSH") if p in protocols) + " Service Report"
    out = [
        '<!doctype html><html lang="en-US"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        "style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">",
        f"<title>{title}</title><style>{_REPORT_CSS}</style></head><body>",
        '<header><div><div class="meta">',
        f"<span>check_tls_local · {_html(_version(report))}</span>",
        '<span class="demo">SAMPLE DATA · No live scan</span>' if report["demo"] else "",
        f"<span>{stamp}</span></div><h1>{title}</h1>",
        f"<p>{_html(report['policy'])}</p></div></header>",
        '<main><section id="overview"><div class="sectionhead">',
        f"<h2>Overview · {_report_size(report)}</h2></div>",
        '<dl class="legend" aria-label="Endpoint counts by status">',
    ]
    for status, meaning, count in _status_counts(report):
        badge = _badge(STATUS_TONE[status], f"{count} {status}")
        out.append(f"<div><dt>{badge}</dt><dd>{meaning}</dd></div>")
    out.append("</dl>")
    for name, meaning in _legend(report):
        out.append(f'<p class="small"><strong>{_html(name)}</strong> · {_html(meaning)}</p>')
    if tables:
        out.append('<nav aria-label="Jump to a detail table">')
        for j, table in enumerate(tables, 1):
            out.append(f'<a href="#table-{j}">{_html(table["title"])} ({len(table["rows"])})</a>')
        out.append("</nav>")
    out.extend(_html_overview(report, targets))
    summary = _pq_summary(report)
    if summary:
        out.append(f"<p>{summary}</p>")
    out.append(f"<p><strong>{_html(_exit_summary(report))}</strong></p></section>")
    if tables:
        out.append("<section><h2>Findings and measurements</h2>")
        out.extend(_html_details(tables, first))
        out.append("</section>")
    out.append("<section><h2>Scope</h2>")
    for cls, lines in [("notes", list(_scope(report))), ("clients", report["clients"])]:
        if lines:
            entries = "".join(f"<li>{_html(line)}</li>" for line in lines)
            out.append(f'<ul class="{cls}">{entries}</ul>')
    out.append(
        "</section></main><footer>Contains server configuration details. Share with care.</footer></body></html>"
    )
    save_private_report(path, "\n".join(out))
