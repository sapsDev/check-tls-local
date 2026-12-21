"""Generate a self-contained HTML report with escaped, untrusted input."""

from __future__ import annotations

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
from .runtime import plain_text, save_private_report
from .web import web_tone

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
a,code,dd,dt,.clients,li,td,th,summary,p{overflow-wrap:anywhere}
section{margin:26px 0;scroll-margin-top:12px}
.sectionhead{margin-bottom:12px}
.sectionhead span,footer,.small{color:var(--muted);font-size:14px}
.label{display:inline-flex;align-items:baseline;gap:5px;max-width:100%}
.label span{min-width:0}
.mark{display:inline-grid;place-items:center;font:bold 15px/1 ui-monospace,monospace;width:20px;height:20px;border-radius:4px;color:#0a1424;flex:none}
.good{background:#00e676}.warn{background:#ffff66}.bad{background:#ff4755}
.unknown,.info{background:#38a8ff}.muted{background:#dbe4ef}
.legend,.panel,.checks,table{border:1px solid var(--line);background:white;border-radius:9px}
.checks{font-size:14px}
.checks>div{display:grid;grid-template-columns:10rem 8rem minmax(0,1fr);gap:4px 12px;padding:7px 14px;break-inside:avoid}
.checks>div+div{border-top:1px solid var(--line)}
.checks dt,.checks .label{font-weight:600}
.checks .action{display:block;font-weight:600}
.legend{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;margin-bottom:14px;padding:15px 18px}
.legend{margin-top:12px}.legend dt{font-weight:700;margin:0 0 3px}
.legend dd{color:var(--muted);font-size:14px}
table{margin:12px 0;width:100%;border-spacing:0;table-layout:fixed;overflow:hidden;font-size:14px}
th,td{text-align:left;vertical-align:top;padding:13px 10px}
thead th{background:#dfe9f6;font-size:13px;vertical-align:bottom}
.overview col.number{width:3%}
.overview col.host{width:10%}
.overview col.service_type,.overview col.family_port,.overview col.identity,.overview col.http2{width:5%}
.overview col.address,.overview col.action{width:7%}
.overview col.status{width:6%}
.overview col.revocation{width:7.5%}
.overview col.tls_baseline,.overview col.negotiated_protocol{width:5%}
.overview col.auto_exchange{width:8%}
.overview col.alpn{width:5.5%}
.overview col.pq_works,.overview col.free_works,.overview col.pq_auto,.overview col.free_auto{width:4%}
.overview .label{flex-wrap:wrap;gap:2px 4px}
.overview th[scope=colgroup]{background:#163969;color:white;padding:8px 6px}
.overview th[scope=colgroup]+th{border-left:1px solid #99bbdd}
.overview .group{border-left:1px solid var(--line)}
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
.overview{table-layout:auto}
.overview colgroup col[class]{width:auto}
.overview th,.overview td[data-heading="Status"],.overview td[data-heading="Service"],
.overview td[data-heading="Family:Port"] code,.overview td[data-heading="Revocation"] .label,
.overview td[data-heading*=" · Works"] .label,.overview td[data-heading*=" · Auto"] .label,
.overview td[data-heading="Web · ALPN"] .label,.overview td[data-heading="Auto · Server identity"] .label{overflow-wrap:normal}
.overview td[data-heading="IP address"] code{display:inline-block;min-width:15ch;max-width:19ch}
.overview td[data-heading="Host"]{min-width:13ch}
.overview td[data-heading="Next step"]{min-width:11ch}
table{overflow:visible}
thead{position:sticky;top:0;z-index:1}
thead tr:first-child th:first-child{border-top-left-radius:8px}
thead tr:first-child th:last-child{border-top-right-radius:8px}
.overview tbody tr,.matrix tbody tr{scroll-margin-top:130px}
.matrix{table-layout:auto}
.matrix td:nth-child(2){max-width:17rem}
.matrix td:nth-child(3){max-width:19rem}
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
.overview thead th{font-size:12px}
.overview .mark{width:17px;height:17px;font-size:13px}
.overview th,.overview td{padding:12px 4px}
}
@media screen and (max-width:1300px){
.overview th,.overview td{padding:9px 14px}
.overview colgroup{display:none}
.overview .group{border-left:none;border-top:2px solid #9abce5}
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
td{display:grid;grid-template-columns:9rem minmax(0,1fr);column-gap:10px}
td::before{content:attr(data-heading);font-weight:600;color:var(--muted)}
}
@media screen and (max-width:720px){
main,header>div,footer{width:100%;padding-left:14px;padding-right:14px}
tbody{grid-template-columns:minmax(0,1fr)}
.legend{gap:12px;padding:12px}
.checks>div{grid-template-columns:minmax(0,1fr) auto;padding:10px 12px}
.checks dd:last-child{grid-column:1/-1}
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
.overview th[scope=colgroup]{color:#111;background:white;border-bottom:1px solid #111}
.checks{font-size:9pt}
.matrix thead th:first-child{width:2.7rem}
section{margin:12px 0}
a{color:inherit;text-decoration:none}
.mark{border:1px solid #111;print-color-adjust:exact;-webkit-print-color-adjust:exact}
nav,.back,.sectionhead a,summary::before{display:none}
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


def _status_badge(status, count=None):
    if status == "PLAN":
        status = "REVIEW"
    label = status if count is None else f"{count} {status}"
    return _badge(STATUS_TONE.get(status, "muted"), label)


def _html_table(kind, title, headers):
    yield f'<table class="{kind}" aria-label="{_html(title)}"><thead><tr>'
    for name in headers:
        yield f'<th scope="col">{_html(name)}</th>'
    yield "</tr></thead><tbody>"


def _detail_address(table, row):
    """Some tables cover a whole service. Only an explicit IP column identifies an endpoint."""
    headers = table["headers"]
    return row[headers.index("IP address")] if "IP address" in headers else ""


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
            ip = _detail_address(table, row)
            for number in row[0].split(", "):
                address = ip if (number, ip) in first else ""
                targets.setdefault((number, address, "host"), (j, k))
                if table.get("id") == "actions":
                    targets.setdefault((number, address, "action"), (j, k))
                elif table.get("id") == "alpn" and address:
                    targets.setdefault((number, address, "http2"), (j, k))
                elif table.get("id") == "revocation":
                    # All IP rows share one certificate check. Link to the method
                    # behind the verdict, even when the first row says Absent.
                    result = row[table["headers"].index("Result")]
                    targets.setdefault((number, "", "revocation"), (j, k))
                    targets.setdefault((number, "", ("revocation", result)), (j, k))
    return first, targets


def _overview_link(row, targets, key):
    """Link to this address's measurements or the highest priority applicable finding."""
    number = str(row["number"])
    endpoint = targets.get((number, row["address"], key))
    service = targets.get((number, "", key))
    target = endpoint or service
    if key == "action" and endpoint and service:
        target = min(endpoint, service)
    elif key == "revocation":
        target = targets.get((number, "", ("revocation", row[key])), service)
    label = _html(row[key])
    if key == "host":
        label = f"<code>{label}</code>"
    elif key in ("http2", "revocation"):
        label = _badge(row[key + "_tone"], row[key])
    if not target:
        return label
    j, k = target
    return f'<a href="#measurement-{j}-{k}">{label}</a>'


def _html_host(row, targets):
    host = _overview_link(row, targets, "host")
    extra = []
    if row["grade"] not in ("–", "-"):
        extra.append("TLS grade " + _html(row["grade"]))
    if row["life"] not in ("–", "-"):
        days = _html(row["life"]).removesuffix("d")
        unit = "day" if days in ("1", "-1") else "days"
        if days.startswith("-"):
            extra.append(f"Expired within the last {days[1:]} {unit}")
        else:
            extra.append("Expires in under 1 day" if days == "0" else f"Expires in {days} {unit}")
    if extra:
        host += '<br><span class="small">' + " · ".join(extra) + "</span>"
    return f"<span>{host}</span>"


def _overview_groups(report):
    """Keep separate web measurements outside the automatic TLS and SSH handshake."""
    services = report["services"]
    yield (
        "Endpoint",
        [
            ("number", "No."),
            ("host", "Host"),
            ("service_type", "Service"),
            ("address", "IP address"),
            ("family_port", "Family:Port"),
        ],
    )
    checks = [("status", "Status")]
    if any(s["baseline"] for s in services):
        checks.append(("tls_baseline", "TLS baseline"))
    if any(row.get("revocation_checked") for row in report["endpoints"]):
        checks.append(("revocation", "Revocation"))
    yield "Checks", checks
    if any(s["details"] for s in services):
        yield (
            "Automatic connection",
            [
                ("negotiated_protocol", "Protocol"),
                ("auto_exchange", "Negotiated key exchange"),
                ("identity", "Server identity"),
            ],
        )
        yield "PQ exchange", [("pq_works", "Works"), ("pq_auto", "Auto")]
        if any(s["protocol"] == "TLS" and s["details"] for s in services):
            yield "Without P-256", [("free_works", "Works"), ("free_auto", "Auto")]
    if any(row.get("web_checked") for row in report["endpoints"]):
        yield "Web connection", [("alpn", "ALPN"), ("http2", "HTTP/2")]
    yield "Follow-up", [("action", "Next step")]


def _overview_cell(row, key, targets):
    if key == "host":
        return _html_host(row, targets)
    if (
        key == "action"
        or (key == "http2" and row.get("web_checked"))
        or (key == "revocation" and row.get("revocation_checked"))
    ):
        return _overview_link(row, targets, key)
    if key == "address":
        address = f"<code>{_html(row['address'])}</code>"
        if row["address_scope"] == "dns":
            address += '<span class="small"> · DNS only</span>'
        return f"<span>{address}</span>"
    if key == "family_port":
        return f"<code>{_html(row[key])}</code>"
    if key == "status":
        return _status_badge(row[key])
    value = row.get(key, "–")
    if value != "–" and key + "_tone" in row:
        return _badge(row[key + "_tone"], value)
    return _html(value)


def _html_overview(report, targets):
    groups = list(_overview_groups(report))
    yield '<table class="overview" aria-label="Results by endpoint">'
    for _, columns in groups:
        yield "<colgroup>" + "".join(f'<col class="{key}">' for key, _ in columns) + "</colgroup>"
    yield "<thead><tr>"
    for title, columns in groups:
        yield f'<th scope="colgroup" colspan="{len(columns)}">{_html(title)}</th>'
    yield "</tr><tr>"
    cells = []
    for title, columns in groups:
        for index, (key, name) in enumerate(columns):
            start = ' class="group"' if not index and key != "number" else ""
            yield f'<th scope="col"{start}>{_html(name)}</th>'
            # On narrow screens the group headings move into the row cards.
            if name in ("Works", "Auto"):
                name = f"{title} · {name}"
            elif title == "Automatic connection":
                name = f"Auto · {name}"
            elif title == "Web connection":
                name = f"Web · {name}"
            cells.append((key, start, _html(name)))
    yield "</tr></thead><tbody>"
    for i, row in enumerate(report["endpoints"], 1):
        number = int(row["number"])
        yield f'<tr id="endpoint-{i}"><th scope="row"><span class="number">{number}</span></th>'
        for key, start, name in cells[1:]:
            cell = _overview_cell(row, key, targets)
            yield f'<td{start} data-heading="{name}">{cell}</td>'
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
                address = _detail_address(table, row)
                for number in row[0].split(", "):
                    target = first.get((number, address)) or first.get((number, ""))
                    label = _html(number)
                    links.append(f'<a href="#{target}">{label}</a>' if target else label)
                yield f'<tr id="measurement-{j}-{k}"><th scope="row">{", ".join(links)}</th>'
                for name, value in zip(table["headers"][1:], row[1:]):
                    cell = f"<span>{_html(value)}</span>"
                    if name == "Priority":
                        status = value[2:] if value.startswith(("! ", "? ", "X ", "+ ")) else value
                        if status in STATUS_TONE:
                            cell = _status_badge(status)
                    elif name == "HTTP/2" and value != "–":
                        cell = _badge(web_tone(value), value)
                    elif name == "Revocation" or (name == "Result" and table["id"] == "revocation"):
                        cell = _badge(_revocation_tone(value, method=name == "Result"), value)
                    yield f'<td data-heading="{_html(name)}">{cell}</td>'
                yield "</tr>"
            yield "</tbody></table>"
        else:
            yield "<p>No rows match this selection.</p>"
        yield '<a class="back" href="#overview">↑ Back to overview</a></div></details>'


def _html_readiness(report):
    """Present the capabilities recorded on the scanner, even when reading an older report."""
    checks = report.get("readiness", [])
    clients = [] if report["demo"] else report.get("clients", [])
    if not checks and not clients and not report.get("saved"):
        return
    yield '<section><div class="sectionhead"><h2>Local clients at scan time</h2>'
    yield '<a href="#overview">Skip to results ↓</a></div>'
    if checks:
        tones = {"INFO": "info", "READY": "good", "LIMITED": "warn", "UNAVAILABLE": "bad"}
        yield '<dl class="checks">'
        for row in checks:
            status = row["status"]
            badge = _badge(tones.get(status, "muted"), status)
            yield f"<div><dt>{_html(row['name'])}</dt><dd>{badge}</dd><dd>{_html(row['detail'])}"
            if row.get("action"):
                yield f'<span class="action">{_html(row["action"])}</span>'
            yield "</dd></div>"
        yield "</dl>"
    else:
        if report.get("saved"):
            yield "<p>No client readiness checks were recorded in this file.</p>"
        if clients:
            yield '<ul class="clients">'
            for line in clients:
                yield f"<li>{_html(line)}</li>"
            yield "</ul>"
    yield "</section>"


def write_admin_html(path, report):
    """Produce an offline report with no scripts or external resources."""
    first, targets = _html_links(report)
    tables = report.get("tables", [])
    stamp = _html(report["generated_at"]).replace("T", " ").replace("+00:00", " UTC")
    protocols = {s["protocol"] for s in report["services"]}
    title = " and ".join(p for p in ("TLS", "SSH") if p in protocols) + " Service Report"
    source = "Saved data · No new connections" if report.get("saved") else "Live scan"
    if report["demo"]:
        source = (
            "SAMPLE DATA · No live scan"
            if not report.get("saved")
            else "SAVED SAMPLE DATA · No live scan"
        )
    out = [
        '<!doctype html><html lang="en-US"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        "style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">",
        f"<title>{title}</title><style>{_REPORT_CSS}</style></head><body>",
        '<header><div><div class="meta">',
        f"<span>check_tls_local · {_html(_version(report))}</span>",
        f'<span class="demo">{source}</span>' if report["demo"] else f"<span>{source}</span>",
        f"<span>{stamp}</span></div><h1>{title}</h1>",
        f"<p>{_html(report['policy'])}</p></div></header>",
        "<main>",
        *_html_readiness(report),
        '<section id="overview"><div class="sectionhead">',
        f"<h2>Overview · {_html(_report_size(report))}</h2>",
        '<a href="#details">Jump to detail tables ↓</a>' if tables else "",
        "</div>",
        '<dl class="legend" aria-label="Endpoint counts by status">',
    ]
    for status, meaning, count in _status_counts(report):
        badge = _status_badge(status, count)
        out.append(f"<div><dt>{badge}</dt><dd>{_html(meaning)}</dd></div>")
    out.append("</dl>")
    for name, meaning in _legend(report):
        out.append(f'<p class="small"><strong>{_html(name)}</strong> · {_html(meaning)}</p>')
    out.extend(_html_overview(report, targets))
    summary = _pq_summary(report)
    if summary:
        out.append(f"<p>{_html(summary)}</p>")
    out.append(f"<p><strong>{_html(_exit_summary(report))}</strong></p></section>")
    if tables:
        out.append('<section id="details"><h2>Findings and measurements</h2>')
        out.append('<nav aria-label="Jump to a detail table">')
        for j, table in enumerate(tables, 1):
            out.append(f'<a href="#table-{j}">{_html(table["title"])} ({len(table["rows"])})</a>')
        out.append("</nav>")
        out.extend(_html_details(tables, first))
        out.append("</section>")
    notes = list(_scope(report))
    if notes:
        out.append('<section><h2>Scope</h2><ul class="notes">')
        out.extend(f"<li>{_html(line)}</li>" for line in notes)
        out.append("</ul></section>")
    out.append(
        "</main><footer>Contains server configuration details. Share with care.</footer></body></html>"
    )
    save_private_report(path, "\n".join(out))
