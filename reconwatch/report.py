"""summary.json, report.md and report.html for one run, plus the run-to-run diff.

Everything shown (page titles, banners, URLs, whois text) comes from the
target or third parties, so it is attacker-controlled. The HTML renderer
escapes every value and only links real http(s) URLs; a recon report that ran
a target's <script> title would be a stored XSS in our own tool.
"""

from __future__ import annotations

import html
import json
import re
from pathlib import Path
from urllib.parse import quote

from . import __version__
from .active import DEAD, HTTP_TRACKED, PATH_TAGS, TAG_ORDER
from .context import Ctx
from .targets import hostname_of

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info", "unknown"]
DIFF_KINDS = [("finding", "nuclei findings"), ("secret", "possible secrets in JavaScript"),
              ("attention", "things worth a manual look"), ("host", "subdomains"), ("port", "open ports"),
              ("http", "live web services"), ("js_endpoint", "endpoints in JavaScript"),
              ("url", "interesting URLs"), ("param", "hidden parameters (arjun)"), ("path", "paths (ffuf)"),
              ("network", "networks the target sits in")]

KEYWORDS = {
    "admin": "admin interface", "login": "login page", "signin": "login page", "sso": "login page",
    "dashboard": "dashboard", "portal": "portal", "jenkins": "Jenkins", "grafana": "Grafana",
    "kibana": "Kibana", "phpmyadmin": "phpMyAdmin", "gitlab": "GitLab", "jira": "Jira",
    "swagger": "API documentation", "api": "API", "graphql": "GraphQL", "staging": "non-production",
    "stage": "non-production", "dev": "non-production", "test": "non-production", "uat": "non-production",
    "internal": "internal-looking", "backup": "backup-looking", "old": "legacy-looking", "vpn": "VPN gateway",
}
RISKY_PORTS = {21: "FTP", 23: "Telnet", 445: "SMB", 1433: "MSSQL", 2375: "Docker API", 3306: "MySQL",
               3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 9200: "Elasticsearch",
               11211: "Memcached", 27017: "MongoDB"}
MAX_URLS = 400
SENSITIVE = dict(PATH_TAGS)["sensitive-file"]


def attention(ctx: Ctx) -> list[dict]:
    """Heuristics that point a tester at what to open first."""
    out = []
    for name, h in sorted(ctx.hosts.items()):
        if h["cname"] and not h["ips"]:
            out.append({"item": name, "why": f"CNAME to {h['cname'][-1]} does not resolve: check for subdomain takeover"})
    for h in ctx.live:
        reasons = []
        words = set(re.split(r"[^a-z0-9]+", f"{hostname_of(h['url'])} {h['title']}".lower()))
        labels = sorted({KEYWORDS[w] for w in words if w in KEYWORDS})
        if labels:
            reasons.append(", ".join(labels))
        if h["status"] in (401, 403):
            reasons.append(f"{h['status']}: access control in front of something")
        elif h["status"] and h["status"] >= 500:
            reasons.append(f"{h['status']} server error")
        if "index of /" in h["title"].lower():
            reasons.append("directory listing")
        if reasons:
            out.append({"item": h["url"], "why": "; ".join(reasons)})
    for url, p in sorted(ctx.paths.items()):
        if p.get("status") == 200 and SENSITIVE.search(url.split("?", 1)[0]):
            out.append({"item": url, "why": "sensitive-looking file answers 200: check what it exposes"})
    for shape, u in sorted(ctx.urls.items()):
        if u.get("status") == 200 and "sensitive-file" in u["tags"] and not u.get("catchall") and shape not in ctx.paths:
            out.append({"item": shape, "why": "sensitive-looking file from the archives still answers 200: "
                                              "check what it exposes"})
    for key, p in sorted(ctx.ports.items()):
        if p["port"] in RISKY_PORTS:
            out.append({"item": key, "why": f"{RISKY_PORTS[p['port']]} port is open"})
    return out


def _http_changes(old: dict, now: dict) -> list[str]:
    out = []
    for field, label in (("status", "status"), ("title", "title"), ("webserver", "server")):
        if field in old and old[field] != now.get(field):
            out.append(f"{label} {old[field] or 'none'} -> {now.get(field) or 'none'}")
    if "tech" in old and set(old["tech"]) != set(now.get("tech") or []):
        added, removed = set(now.get("tech") or []) - set(old["tech"]), set(old["tech"]) - set(now.get("tech") or [])
        out.append("technologies " + ", ".join([f"+{t}" for t in sorted(added)] + [f"-{t}" for t in sorted(removed)]))
    return out


def _host_changes(ctx: Ctx) -> list[str]:
    """Known names that started or stopped resolving, or whose CNAME moved."""
    out = []
    for name, now, old in ctx.db.changed(ctx.run_id, "host"):
        if "resolves" in old and old["resolves"] != now.get("resolves"):
            out.append(f"{name}: now resolves to {', '.join(now.get('ips') or [])}" if now.get("resolves")
                       else f"{name}: stopped resolving")
        if "cname_to" in old and old["cname_to"] != now.get("cname_to"):
            out.append(f"{name}: CNAME {old['cname_to'] or 'none'} -> {now.get('cname_to') or 'none'}")
    return out


def build_diff(ctx: Ctx, attention_known: bool) -> dict:
    """What is new, what changed and what went away since the earlier runs.

    `new` holds assets first seen in this run. `groups` holds the other kinds
    of change as ready-to-print lines."""
    first = ctx.db.is_first_run(ctx.run_id)
    if first:
        return {"first_run": True, "new": {}, "changed": [], "groups": [], "total_new": 0}
    new = {kind: [k for k, _ in ctx.db.new(ctx.run_id, kind)] for kind, _ in DIFF_KINDS}
    # The first time a kind is recorded there is nothing to compare it with.
    if not attention_known:
        new["attention"] = []
    if ctx.js.get("baseline"):
        new["js_endpoint"] = []
    for kind in ctx.baseline:
        new[kind] = []
    changed = [{"url": url, "changes": _http_changes(old, data),
                "was": {f: old.get(f) for f in HTTP_TRACKED}, "now": {f: data.get(f) for f in HTTP_TRACKED}}
               for url, data, old in ctx.db.changed(ctx.run_id, "http")]
    changed = [c for c in changed if c["changes"]]      # e.g. the same technologies in another order
    groups = [{"label": label, "items": items} for label, items in (
        ("DNS changes", _host_changes(ctx)),
        ("JavaScript files that changed", [k for k, _, _ in ctx.db.changed(ctx.run_id, "js")]),
        ("Ports no longer open", ctx.gone.get("port", [])),
        ("Web services no longer answering", ctx.gone.get("http", [])),
    ) if items]
    return {"first_run": False, "new": new, "changed": changed, "groups": groups,
            "total_new": sum(len(v) for v in new.values()) + len(changed) + sum(len(g["items"]) for g in groups)}


def build_summary(ctx: Ctx, meta: dict) -> dict:
    # Best lead first: by the most valuable tag, then endpoints with more tags.
    tag_rank = {t: i for i, t in enumerate(TAG_ORDER)}
    # Endpoints known to be gone sink to the bottom; among equals one that
    # answered goes ahead of one nobody checked.
    urls = sorted(ctx.urls.items(), key=lambda kv: (kv[1].get("status") in DEAD,
                                                    min(tag_rank.get(t, 99) for t in kv[1]["tags"]),
                                                    "status" not in kv[1], -len(kv[1]["tags"]), kv[0]))
    resolved = sum(1 for h in ctx.hosts.values() if h["ips"])
    rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    findings = sorted(ctx.findings.values(), key=lambda f: (rank.get(f["severity"], 9), f["template"], f["matched_at"]))
    # Remembered like any other asset, so a new takeover candidate or a new
    # risky port shows up in the diff and the alert, not only in the table.
    worth = attention(ctx)
    ctx.db.upsert(ctx.run_id, "attention", {f"{a['item']}: {a['why']}": {} for a in worth})
    attention_known = bool(ctx.db.mark_done(ctx.run_id, "attention"))
    return {
        "tool": "reconwatch", "version": __version__, **meta,
        "stages": ctx.stage_log,
        "counts": {"subdomains": len(ctx.hosts), "resolved": resolved, "out_of_scope_dropped": ctx.dropped,
                   "open_ports": len(ctx.ports), "live": len(ctx.live), "urls": ctx.url_total,
                   "interesting_urls": len(ctx.urls), "paths": len(ctx.paths),
                   "findings": len(findings), "js_files": ctx.js.get("files", 0),
                   "secrets": len(ctx.js.get("secrets", [])),
                   "params": sum(len(p["params"]) for p in ctx.params.values()),
                   "screenshots": len(ctx.screenshots)},
        "diff": build_diff(ctx, attention_known),
        "findings": findings,
        "attention": worth,
        "js": {"files": ctx.js.get("files", 0), "secrets": ctx.js.get("secrets", []),
               "endpoints": ctx.js.get("endpoints", [])},
        "params": [{"url": u, **p} for u, p in sorted(ctx.params.items())],
        "networks": ctx.networks,
        "whois": ctx.whois,
        "reverse_dns": ctx.ptr,
        "live": [{**h, "screenshot": ctx.screenshots.get(h["url"].rstrip("/"), "")} for h in ctx.live],
        "ports": [ctx.ports[k] for k in sorted(ctx.ports, key=lambda k: (ctx.ports[k]["ip"], ctx.ports[k]["port"]))],
        "urls": [{"shape": shape, **u} for shape, u in urls],
        "paths": [{"url": u, **p} for u, p in sorted(ctx.paths.items())],
        "hosts": [{"name": n, "sources": sorted(h["sources"]), "ips": h["ips"], "cname": h["cname"],
                   "cdn": h["cdn"], "wildcard": h["wildcard"]} for n, h in sorted(ctx.hosts.items())],
    }


def diff_text(s: dict, limit: int = 15) -> str:
    """Short plain-text summary of what is new, used for the webhook alert."""
    d = s["diff"]
    lines = [f"reconwatch: {s['workspace']} run #{s['run_id']}: {d['total_new']} change(s)"]
    for kind, label in DIFF_KINDS:
        items = d["new"].get(kind, [])
        if items:
            lines.append(f"\nNew {label} ({len(items)}):")
            lines += [f"  {i}" for i in items[:limit]]
            if len(items) > limit:
                lines.append(f"  ... and {len(items) - limit} more")
    if d["changed"]:
        lines.append(f"\nChanged web services ({len(d['changed'])}):")
        lines += [f"  {c['url']}: {'; '.join(c['changes'])}" for c in d["changed"][:limit]]
    for g in d["groups"]:
        lines.append(f"\n{g['label']} ({len(g['items'])}):")
        lines += [f"  {i}" for i in g["items"][:limit]]
        if len(g["items"]) > limit:
            lines.append(f"  ... and {len(g['items']) - limit} more")
    return "\n".join(lines)


# ------------------------------------------------------------- Markdown ----

def _md(value) -> str:
    text = "" if value is None else str(value)
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("<", "&lt;").replace("`", "'")


def _md_table(headers: list[str], rows: list[list]) -> list[str]:
    out = ["| " + " | ".join(headers) + " |", "|" + " --- |" * len(headers)]
    out += ["| " + " | ".join(_md(c) for c in row) + " |" for row in rows]
    return out + [""]


def _tech(h: dict) -> str:
    return ", ".join(dict.fromkeys(h["tech"] + h.get("whatweb", [])))


def _status(u: dict) -> str:
    """Liveness of an endpoint: its status code, or empty if nobody asked."""
    if u.get("status") is None:
        return ""
    return f"{u['status']} (host answers 200 to anything)" if u.get("catchall") else str(u["status"])


def _prefixes(n: dict) -> str:
    if n["prefixes"]:
        return ", ".join(n["prefixes"])
    return f"{n['prefix_count']} prefixes: a large network, probably a hosting provider" if n["prefix_count"] else ""


NETWORK_NOTE = ("Autonomous systems the target's addresses sit in, and what else a small one announces. "
                "These are leads, not scope: nothing here was scanned. Ask the programme before touching "
                "an address that is not listed in its scope.")


def _service(p: dict) -> str:
    return " ".join(x for x in (p["service"], p["product"], p["version"]) if x)


def render_markdown(s: dict) -> str:
    c, d = s["counts"], s["diff"]
    L = [f"# Recon report: {_md(s['workspace'])}", "",
         f"Run #{s['run_id']} started {s['started']}, took {s['duration_seconds']} s, profile `{s['profile']}`."
         + (" **Interrupted: results are partial.**" if s["interrupted"] else ""), "",
         f"Targets: {_md(', '.join(s['targets']))}  ", f"Scope: {_md(s['scope'])}", "",
         f"**{c['subdomains']}** subdomains ({c['resolved']} resolve), **{c['open_ports']}** open ports, "
         f"**{c['live']}** live web services, **{c['urls']}** URLs ({c['interesting_urls']} interesting endpoints), "
         f"**{c['paths']}** fuzzed paths.", ""]
    L += ["## New since last run", ""]
    if d["first_run"]:
        L += ["First run for this workspace: everything below is the baseline. Later runs list only what changed.", ""]
    elif not d["total_new"]:
        L += ["Nothing new.", ""]
    else:
        for kind, label in DIFF_KINDS:
            if d["new"].get(kind):
                L += [f"**New {label} ({len(d['new'][kind])})**", ""] + [f"- {_md(i)}" for i in d["new"][kind][:100]] + [""]
        if d["changed"]:
            L += ["**Changed web services**", ""] + _md_table(
                ["URL", "What changed"], [[x["url"], "; ".join(x["changes"])] for x in d["changed"]])
        for g in d["groups"]:
            L += [f"**{g['label']} ({len(g['items'])})**", ""] + [f"- {_md(i)}" for i in g["items"][:100]] + [""]
    if s["findings"]:
        L += ["## Findings (nuclei)", "", "Template matches. Confirm each one by hand before reporting it.", ""]
        L += _md_table(["Severity", "Finding", "Matched at", "Template"],
                       [[f["severity"], f["name"], f["matched_at"], f["template"]] for f in s["findings"]])
    if s["attention"]:
        L += ["## Worth a manual look", ""] + _md_table(["Item", "Why"], [[a["item"], a["why"]] for a in s["attention"]])
    if s["live"]:
        L += ["## Live web services", ""] + _md_table(
            ["URL", "Status", "Title", "Server", "Technologies", "IP", "CDN"],
            [[h["url"], h["status"], h["title"], h["webserver"], _tech(h), h["ip"], h["cdn"]] for h in s["live"]])
    if s["ports"]:
        L += ["## Open ports", ""] + _md_table(
            ["IP", "Port", "Service"], [[p["ip"], f"{p['port']}/{p['proto']}", _service(p)] for p in s["ports"]])
    if s["urls"]:
        L += ["## Interesting endpoints", "",
              "Parameter and path names that hint at a bug class. These are leads for manual testing, not findings.", ""]
        L += _md_table(["Tags", "Example URL", "Status", "Sources"],
                       [[", ".join(u["tags"]), u["example"], _status(u), ", ".join(u["sources"])]
                        for u in s["urls"][:MAX_URLS]])
        if len(s["urls"]) > MAX_URLS:
            L += [f"{len(s['urls']) - MAX_URLS} more in summary.json.", ""]
    if s["js"]["files"]:
        L += ["## JavaScript", "", f"{s['js']['files']} files read, {len(s['js']['endpoints'])} endpoints found in them.", ""]
        if s["js"]["secrets"]:
            L += ["Possible secrets, shown shortened. Open the file to confirm before reporting.", ""]
            L += _md_table(["Type", "Value", "File"], [[x["type"], x["value"], x["file"]] for x in s["js"]["secrets"]])
        L += [f"- {_md(e)}" for e in s["js"]["endpoints"][:MAX_URLS]] + [""]
        if len(s["js"]["endpoints"]) > MAX_URLS:
            L += [f"{len(s['js']['endpoints']) - MAX_URLS} more in summary.json.", ""]
    if s["params"]:
        L += ["## Hidden parameters (arjun)", "",
              "Parameters these endpoints react to although no collected URL uses them.", ""]
        L += _md_table(["URL", "Parameters", "Hints"],
                       [[p["url"], ", ".join(p["params"]), ", ".join(p["tags"])] for p in s["params"]])
    if s["paths"]:
        L += ["## Content discovery (ffuf)", ""] + _md_table(
            ["URL", "Status", "Length"], [[p["url"], p["status"], p["length"]] for p in s["paths"]])
    if s["networks"]:
        L += ["## Networks", "", NETWORK_NOTE, ""] + _md_table(
            ["ASN", "Name", "Target addresses in it", "Announces"],
            [[n["asn"], n["name"], ", ".join(n["ips"][:10]) + (f" and {len(n['ips']) - 10} more" if len(n["ips"]) > 10 else ""),
              _prefixes(n)] for n in s["networks"]])
    if s["whois"]:
        L += ["## Whois", ""]
        for subject, info in s["whois"].items():
            L += [f"**{_md(subject)}**", ""] + [
                f"- {k}: {_md(', '.join(v) if isinstance(v, list) else v)}" for k, v in info.items()] + [""]
    if s["reverse_dns"]:
        L += ["## Reverse DNS", ""] + _md_table(["IP", "Names"], [[ip, ", ".join(n)] for ip, n in s["reverse_dns"].items()])
    if s["hosts"]:
        L += ["## All subdomains", ""] + _md_table(
            ["Name", "IPs", "CNAME", "CDN", "Found by"],
            [[h["name"] + (" (wildcard)" if h["wildcard"] else ""), ", ".join(h["ips"]), ", ".join(h["cname"]),
              h["cdn"], ", ".join(h["sources"])] for h in s["hosts"]])
    L += ["## Stages", ""] + _md_table(["Tool", "Status", "Detail", "Seconds"],
                                       [[st["name"], st["status"], st["detail"], st["seconds"]] for st in s["stages"]])
    return "\n".join(L)


# ----------------------------------------------------------------- HTML ----

CSS = """
:root{--bg:#fff;--fg:#1c1e21;--muted:#62676d;--line:#dfe2e6;--card:#f5f6f8;--accent:#0b62d6;--new:#0a7a3d}
@media(prefers-color-scheme:dark){:root{--bg:#15171a;--fg:#e4e6ea;--muted:#9aa0a8;--line:#30343a;--card:#1e2126;--accent:#6aa9ff;--new:#4cc38a}}
*{box-sizing:border-box}body{margin:0 auto;max-width:1200px;padding:24px;background:var(--bg);color:var(--fg);
font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 8px;padding-bottom:4px;border-bottom:1px solid var(--line)}
.meta,.note{color:var(--muted);font-size:13px}.warn{color:#c2410c;font-weight:600}
.cards{display:flex;flex-wrap:wrap;gap:10px;margin:16px 0}.card{background:var(--card);border-radius:8px;padding:10px 16px;min-width:120px}
.card b{display:block;font-size:22px}.card span{color:var(--muted);font-size:12px}
.wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:13px}
th,td{text-align:left;padding:6px 10px;border-bottom:1px solid var(--line);vertical-align:top;word-break:break-word}
th{color:var(--muted);font-weight:600;white-space:nowrap}a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
.tag{display:inline-block;background:var(--card);border:1px solid var(--line);border-radius:10px;padding:0 8px;margin:0 4px 2px 0;font-size:12px}
.new{color:var(--new);font-weight:600}
.sev{display:inline-block;white-space:nowrap;border-radius:4px;padding:0 8px;font-size:12px;font-weight:600;color:#fff;background:#6b7280}
.sev.critical{background:#9f1239}.sev.high{background:#c2410c}.sev.medium{background:#a16207}.sev.low{background:#1d6fb8}
#filter{width:100%;max-width:420px;padding:7px 10px;margin:4px 0 0;border:1px solid var(--line);border-radius:6px;
background:var(--bg);color:var(--fg);font:inherit}ul{margin:4px 0 12px;padding-left:20px}
img.shot{width:160px;border:1px solid var(--line);border-radius:4px;display:block}
details{margin:8px 0}summary{cursor:pointer;color:var(--muted)}
"""


# Static script, no target data: hides table rows that do not contain the typed text.
FILTER_JS = """
document.getElementById('filter').addEventListener('input', function () {
  var q = this.value.toLowerCase();
  document.querySelectorAll('tbody tr').forEach(function (tr) {
    tr.style.display = tr.textContent.toLowerCase().indexOf(q) === -1 ? 'none' : '';
  });
  if (q) document.querySelectorAll('details').forEach(function (d) { d.open = true; });
});
"""


def _e(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _link(url: str) -> str:
    """Link only real http(s) URLs so a value like javascript:... is never clickable."""
    if str(url).lower().startswith(("http://", "https://")):
        return f'<a href="{_e(url)}" rel="noopener noreferrer" target="_blank">{_e(url)}</a>'
    return _e(url)


def _table(headers: list[str], rows: list[list[str]]) -> str:
    """Cells must already be escaped HTML."""
    head = "".join(f"<th>{_e(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    return f'<div class="wrap"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def _tags(items) -> str:
    return "".join(f'<span class="tag">{_e(i)}</span>' for i in items)


def render_html(s: dict) -> str:
    c, d = s["counts"], s["diff"]
    P = [f"<h1>Recon report: {_e(s['workspace'])}</h1>",
         f'<div class="meta">Run #{_e(s["run_id"])} &middot; started {_e(s["started"])} &middot; '
         f'{_e(s["duration_seconds"])} s &middot; profile {_e(s["profile"])} &middot; reconwatch {_e(s["version"])}</div>',
         f'<div class="meta">Targets: {_e(", ".join(s["targets"]))}<br>Scope: {_e(s["scope"])}</div>']
    if s["interrupted"]:
        P.append('<p class="warn">This run was interrupted. Results are partial.</p>')
    cards = [("subdomains", "Subdomains"), ("resolved", "Resolving"), ("open_ports", "Open ports"),
             ("live", "Live web services"), ("urls", "URLs collected"), ("interesting_urls", "Interesting endpoints"),
             ("paths", "Fuzzed paths"), ("findings", "nuclei findings")]
    P.append('<div class="cards">' + "".join(
        f'<div class="card"><b>{_e(c[k])}</b><span>{_e(label)}</span></div>' for k, label in cards) + "</div>")

    P.append('<input id="filter" type="search" placeholder="Filter all tables (host, status, tag, technology...)" '
             'aria-label="Filter all tables">')
    P.append("<h2>New since last run</h2>")
    if d["first_run"]:
        P.append('<p class="note">First run for this workspace: everything below is the baseline. '
                 "Later runs list only what changed.</p>")
    elif not d["total_new"]:
        P.append('<p class="note">Nothing new.</p>')
    else:
        for kind, label in DIFF_KINDS:
            items = d["new"].get(kind, [])
            if items:
                P.append(f'<p class="new">New {_e(label)} ({len(items)})</p><ul>'
                         + "".join(f"<li>{_link(i)}</li>" for i in items[:100]) + "</ul>")
        if d["changed"]:
            P.append('<p class="new">Changed web services</p>' + _table(["URL", "What changed"], [
                [_link(x["url"]), _e("; ".join(x["changes"]))] for x in d["changed"]]))
        for g in d["groups"]:
            P.append(f'<p class="new">{_e(g["label"])} ({len(g["items"])})</p><ul>'
                     + "".join(f"<li>{_link(i)}</li>" for i in g["items"][:100]) + "</ul>")

    if s["findings"]:
        P.append('<h2>Findings (nuclei)</h2><p class="note">Template matches. Confirm each one by hand before '
                 "reporting it.</p>" + _table(["Severity", "Finding", "Matched at", "Template"], [
                     [f'<span class="sev {_e(f["severity"]) if f["severity"] in SEVERITY_ORDER else "unknown"}">'
                      f'{_e(f["severity"])}</span>',
                      _e(f["name"]) + (f'<div class="note">{_e(f["description"][:300])}</div>' if f["description"] else ""),
                      _link(f["matched_at"]), _e(f["template"])] for f in s["findings"]]))
    if s["attention"]:
        P.append("<h2>Worth a manual look</h2>" + _table(
            ["Item", "Why"], [[_link(a["item"]), _e(a["why"])] for a in s["attention"]]))
    if s["live"]:
        shots = any(h["screenshot"] for h in s["live"])
        rows = []
        for h in s["live"]:
            url = _link(h["url"]) + (f'<div class="note">&rarr; {_e(h["final_url"])}</div>' if h["final_url"] else "")
            row = [url, _e(h["status"]), _e(h["title"]), _e(h["webserver"]), _tags(dict.fromkeys(h["tech"] + h["whatweb"])),
                   _e(h["ip"]) + (f' <span class="tag">{_e(h["cdn"])}</span>' if h["cdn"] else "")]
            if shots:
                src = quote(h["screenshot"])
                row.append(f'<a href="{_e(src)}"><img class="shot" loading="lazy" src="{_e(src)}" alt=""></a>'
                           if h["screenshot"] else "")
            rows.append(row)
        P.append("<h2>Live web services</h2>" + _table(
            ["URL", "Status", "Title", "Server", "Technologies", "IP"] + (["Screenshot"] if shots else []), rows))
    if s["ports"]:
        P.append("<h2>Open ports</h2>" + _table(["IP", "Port", "Service"], [
            [_e(p["ip"]), _e(f"{p['port']}/{p['proto']}"), _e(_service(p))] for p in s["ports"]]))
    if s["urls"]:
        P.append('<h2>Interesting endpoints</h2><p class="note">Parameter and path names that hint at a bug class. '
                 "These are leads for manual testing, not findings.</p>" + _table(
                     ["Tags", "Example URL", "Status", "Sources"],
                     [[_tags(u["tags"]), _link(u["example"]), _e(_status(u)), _e(", ".join(u["sources"]))]
                      for u in s["urls"][:MAX_URLS]]))
        if len(s["urls"]) > MAX_URLS:
            P.append(f'<p class="note">{len(s["urls"]) - MAX_URLS} more in summary.json.</p>')
    if s["js"]["files"]:
        P.append(f'<h2>JavaScript</h2><p class="note">{_e(s["js"]["files"])} files read, '
                 f'{len(s["js"]["endpoints"])} endpoints found in them.</p>')
        if s["js"]["secrets"]:
            P.append('<p class="note">Possible secrets, shown shortened. Open the file to confirm before '
                     "reporting.</p>" + _table(["Type", "Value", "File"], [
                         [_e(x["type"]), _e(x["value"]), _link(x["file"])] for x in s["js"]["secrets"]]))
        if s["js"]["endpoints"]:
            P.append(f"<details><summary>{len(s['js']['endpoints'])} endpoints</summary>" + _table(
                ["Endpoint"], [[_e(e)] for e in s["js"]["endpoints"][:MAX_URLS]]) + "</details>")
    if s["params"]:
        P.append('<h2>Hidden parameters (arjun)</h2><p class="note">Parameters these endpoints react to although '
                 "no collected URL uses them.</p>" + _table(["URL", "Parameters", "Hints"], [
                     [_link(p["url"]), _tags(p["params"]), _tags(p["tags"])] for p in s["params"]]))
    if s["paths"]:
        P.append("<h2>Content discovery (ffuf)</h2>" + _table(["URL", "Status", "Length"], [
            [_link(p["url"]), _e(p["status"]), _e(p["length"])] for p in s["paths"]]))
    if s["networks"]:
        P.append(f'<h2>Networks</h2><p class="note">{_e(NETWORK_NOTE)}</p>' + _table(
            ["ASN", "Name", "Target addresses in it", "Announces"],
            [[_e(n["asn"]), _e(n["name"]),
              _e(", ".join(n["ips"][:10]) + (f" and {len(n['ips']) - 10} more" if len(n["ips"]) > 10 else "")),
              _e(_prefixes(n))] for n in s["networks"]]))
    if s["whois"]:
        P.append("<h2>Whois</h2>" + _table(["Subject", "Field", "Value"], [
            [_e(subject), _e(k), _e(", ".join(v) if isinstance(v, list) else v)]
            for subject, info in s["whois"].items() for k, v in info.items()]))
    if s["reverse_dns"]:
        P.append("<h2>Reverse DNS</h2>" + _table(["IP", "Names"], [
            [_e(ip), _e(", ".join(names))] for ip, names in s["reverse_dns"].items()]))
    if s["hosts"]:
        P.append(f"<h2>All subdomains</h2><details><summary>{len(s['hosts'])} names</summary>" + _table(
            ["Name", "IPs", "CNAME", "CDN", "Found by"],
            [[_e(h["name"]) + (' <span class="tag">wildcard</span>' if h["wildcard"] else ""), _e(", ".join(h["ips"])), _e(", ".join(h["cname"])), _e(h["cdn"]), _tags(h["sources"])]
             for h in s["hosts"]]) + "</details>")
    P.append("<h2>Stages</h2>" + _table(["Tool", "Status", "Detail", "Seconds"], [
        [_e(st["name"]), _e(st["status"]), _e(st["detail"]), _e(st["seconds"])] for st in s["stages"]]))
    return ('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            f"<title>Recon report: {_e(s['workspace'])}</title><style>{CSS}</style></head><body>"
            + "\n".join(P) + f"<script>{FILTER_JS}</script></body></html>\n")


def write_reports(outdir: Path, summary: dict) -> dict[str, Path]:
    paths = {"json": outdir / "summary.json", "markdown": outdir / "report.md", "html": outdir / "report.html"}
    paths["json"].write_text(json.dumps(summary, indent=2) + "\n")
    paths["markdown"].write_text(render_markdown(summary) + "\n")
    paths["html"].write_text(render_html(summary))
    return paths
