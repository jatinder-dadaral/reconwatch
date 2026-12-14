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
from .targets import hostname_of, is_hostname, is_ip

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info", "unknown"]
DIFF_KINDS = [("finding", "nuclei findings"), ("secret", "possible secrets in JavaScript"),
              ("git_secret", "secrets in GitHub repositories"), ("attention", "things worth a manual look"),
              ("host", "subdomains"), ("port", "open ports"),
              ("http", "live web services"), ("js_endpoint", "endpoints in JavaScript"),
              ("url", "interesting URLs"), ("param", "hidden parameters (arjun)"), ("path", "paths (ffuf)"),
              ("repo", "public GitHub repositories"), ("bucket", "cloud storage buckets in code"),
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
    # A secret trufflehog confirmed is live is the strongest lead there is.
    for sec in ctx.git.get("secrets", []):
        if sec.get("verified"):
            out.append({"item": f"{sec['detector']} in {sec['repo']}",
                        "why": f"verified live secret in a public repo ({sec['value']}): rotate and report"})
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


GROUP_EVENTS = {"DNS changes": ("host", "changed"), "JavaScript files that changed": ("js", "changed"),
                "Ports no longer open": ("port", "gone"), "Web services no longer answering": ("http", "gone")}


def diff_events(diff: dict) -> list[tuple[str, str, str, str]]:
    """The diff as (kind, key, event, detail) rows for the history table."""
    rows = [(kind, key, "new", "") for kind, keys in diff["new"].items() for key in keys]
    rows += [("http", c["url"], "changed", "; ".join(c["changes"])) for c in diff["changed"]]
    for g in diff["groups"]:
        kind, event = GROUP_EVENTS.get(g["label"], ("other", "changed"))
        for item in g["items"]:
            key, sep, detail = item.partition(": ") if kind == "host" else (item, "", "")
            rows.append((kind, key, event, detail))
    return rows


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
    # Items the user marked with --reviewed stay listed but out of the way.
    reviewed = ctx.db.data("reviewed")
    for a in worth:
        a["reviewed"] = f"{a['item']}: {a['why']}" in reviewed
    findings = [{**f, "reviewed": f"{f['template']} @ {f['matched_at']}" in reviewed} for f in findings]
    diff = build_diff(ctx, attention_known)
    if not diff["first_run"]:
        ctx.db.add_events(ctx.run_id, diff_events(diff))
    seen = {kind: ctx.db.first_seen(kind) for kind in ("host", "http", "port")}
    return {
        "tool": "reconwatch", "version": __version__, **meta,
        "stages": ctx.stage_log,
        "counts": {"subdomains": len(ctx.hosts), "resolved": resolved, "out_of_scope_dropped": ctx.dropped,
                   "open_ports": len(ctx.ports), "live": len(ctx.live), "urls": ctx.url_total,
                   "interesting_urls": len(ctx.urls), "paths": len(ctx.paths),
                   "findings": len(findings), "js_files": ctx.js.get("files", 0),
                   "secrets": len(ctx.js.get("secrets", [])),
                   "params": sum(len(p["params"]) for p in ctx.params.values()),
                   "screenshots": len(ctx.screenshots),
                   "repos": ctx.git.get("repos", 0), "git_secrets": len(ctx.git.get("secrets", [])),
                   "buckets": len(ctx.git.get("buckets", []))},
        "diff": diff,
        "history": {"runs": ctx.db.timeline(), "events": ctx.db.events()},
        "findings": findings,
        "attention": worth,
        "js": {"files": ctx.js.get("files", 0), "secrets": ctx.js.get("secrets", []),
               "endpoints": ctx.js.get("endpoints", [])},
        "github": {"repos": ctx.git.get("repos", 0), "scanned": ctx.git.get("scanned", 0),
                   "verified": ctx.git.get("verified", 0), "secrets": ctx.git.get("secrets", []),
                   "buckets": ctx.git.get("buckets", []), "urls": ctx.git.get("urls", []),
                   "hidden": ctx.git.get("hidden", 0), "noise": ctx.git.get("noise", [])},
        "params": [{"url": u, **p} for u, p in sorted(ctx.params.items())],
        "networks": ctx.networks,
        "whois": ctx.whois,
        "reverse_dns": ctx.ptr,
        "live": [{**h, "screenshot": ctx.screenshots.get(h["url"].rstrip("/"), ""),
                  "first_seen": seen["http"].get(h["url"], "")} for h in ctx.live],
        "ports": [{**ctx.ports[k], "first_seen": seen["port"].get(k, "")}
                  for k in sorted(ctx.ports, key=lambda k: (ctx.ports[k]["ip"], ctx.ports[k]["port"]))],
        "urls": [{"shape": shape, **u} for shape, u in urls],
        "paths": [{"url": u, **p} for u, p in sorted(ctx.paths.items())],
        "hosts": [{"name": n, "sources": sorted(h["sources"]), "ips": h["ips"], "cname": h["cname"],
                   "cdn": h["cdn"], "wildcard": h["wildcard"], "first_seen": seen["host"].get(n, "")}
                  for n, h in sorted(ctx.hosts.items())],
    }


def diff_text(s: dict, limit: int = 15) -> str:
    """Short plain-text summary of what is new, used for the webhook alert."""
    d = s["diff"]
    lines = [f"reconwatch: {s['workspace']} run #{s['run_id']}: {d['total_new']} change(s)"]
    # Findings lead, worst first, each with its severity.
    severity = {f"{f['template']} @ {f['matched_at']}": f["severity"] for f in s["findings"]}
    rank = {name: i for i, name in enumerate(SEVERITY_ORDER)}
    for kind, label in DIFF_KINDS:
        items = d["new"].get(kind, [])
        if kind == "finding":
            items = [f"[{severity.get(i, 'unknown')}] {i}"
                     for i in sorted(items, key=lambda i: (rank.get(severity.get(i, "unknown"), 9), i))]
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


EVENT_LABELS = dict(DIFF_KINDS) | {"js": "JavaScript files"}


def _history_rows(s: dict) -> tuple[list[list], list[list]]:
    runs = [[f"#{r['run']}", r["started"], r["profile"], r["new"], r["changed"], r["gone"]] for r in s["history"]["runs"]]
    events = [[f"#{e['run']}", e["date"], e["event"], EVENT_LABELS.get(e["kind"], e["kind"]),
               e["key"] + (f": {e['detail']}" if e["detail"] else "")] for e in s["history"]["events"]]
    return runs, events


def host_view(s: dict) -> list[dict]:
    """Everything known about each host in one place. Hosts with nothing on
    them (no service, port or finding) are left out; the most interesting come first."""
    cards: dict[str, dict] = {}
    by_ip: dict[str, list[str]] = {}

    def card(name: str) -> dict:
        return cards.setdefault(name, {"name": name, "ips": [], "cname": [], "cdn": "", "first_seen": "",
                                       "services": [], "ports": [], "findings": [], "attention": [], "urls": [],
                                       "params": [], "paths": [], "secrets": []})
    for h in s["hosts"]:
        card(h["name"]).update(ips=h["ips"], cname=h["cname"], cdn=h["cdn"], first_seen=h.get("first_seen", ""))
        for ip in h["ips"]:
            by_ip.setdefault(ip, []).append(h["name"])
    for h in s["live"]:
        card(hostname_of(h["url"]))["services"].append(h)
    for p in s["ports"]:
        for name in by_ip.get(p["ip"]) or [p["ip"]]:
            card(name)["ports"].append(p)
    for key, items, field in (("findings", s["findings"], "matched_at"), ("attention", s["attention"], "item"),
                              ("urls", s["urls"], "shape"), ("params", s["params"], "url"),
                              ("paths", s["paths"], "url"), ("secrets", s["js"]["secrets"], "file")):
        for item in items:
            name = hostname_of(item[field]) or item[field]
            # Findings and manual-look items make a card of their own, but only
            # for a real host: "AWS in acme/web" (a GitHub secret) is not one.
            if name in cards or (key in ("findings", "attention") and (is_hostname(name) or is_ip(name))):
                card(name)[key].append(item)
    keep = [c for c in cards.values() if c["services"] or c["ports"] or c["findings"] or c["attention"]]
    rank = {sev: i for i, sev in enumerate(SEVERITY_ORDER)}
    keep.sort(key=lambda c: (min([rank.get(f["severity"], 9) for f in c["findings"] if not f.get("reviewed")] or [99]),
                             -sum(1 for a in c["attention"] if not a.get("reviewed")), -len(c["services"]), c["name"]))
    return keep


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
        L += _md_table(["Severity", "Finding", "Matched at", "Template", "Reviewed"],
                       [[f["severity"], f["name"], f["matched_at"], f["template"], "yes" if f.get("reviewed") else ""]
                        for f in s["findings"]])
    todo = [a for a in s["attention"] if not a.get("reviewed")]
    if todo:
        L += ["## Worth a manual look", ""] + _md_table(["Item", "Why"], [[a["item"], a["why"]] for a in todo])
    if len(todo) < len(s["attention"]):
        L += [f"{len(s['attention']) - len(todo)} more were marked as reviewed and are not listed.", ""]
    if s["live"]:
        L += ["## Live web services", ""] + _md_table(
            ["URL", "Status", "Title", "Server", "Technologies", "IP", "CDN", "First seen"],
            [[h["url"], h["status"], h["title"], h["webserver"], _tech(h), h["ip"], h["cdn"], h.get("first_seen", "")]
             for h in s["live"]])
    if s["ports"]:
        L += ["## Open ports", ""] + _md_table(
            ["IP", "Port", "Service", "First seen"],
            [[p["ip"], f"{p['port']}/{p['proto']}", _service(p), p.get("first_seen", "")] for p in s["ports"]])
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
    g = s["github"]
    if g["repos"]:
        L += ["## GitHub OSINT", "",
              f"{g['repos']} public repositories, {g['scanned']} scanned: {len(g['secrets'])} possible secrets "
              f"({g['verified']} verified), {len(g['buckets'])} buckets, {len(g['urls'])} in-scope URLs."
              + (f" {g['hidden']} likely false positives (lockfile checksums, image data, example keys) "
                 "left out; the scanners' ones are listed under github.noise in summary.json."
                 if g.get("hidden") else ""), ""]
        if g["secrets"]:
            L += ["Secrets are shown shortened. Verify, then rotate and report before anything else.", ""]
            L += _md_table(["Detector", "Value", "Verified", "Where"],
                           [[x["detector"], x["value"], "yes" if x["verified"] else "",
                             f"{x['repo']}:{x['file']}" if x.get("file") else x["repo"]] for x in g["secrets"]])
        if g["buckets"]:
            L += ["Cloud storage buckets referenced in code (check each for public access):", ""]
            L += _md_table(["Bucket", "Kind", "Repo", "File"],
                           [[b["name"], b["kind"], b["repo"], b["file"]] for b in g["buckets"]])
        if g["urls"]:
            L += ["In-scope URLs found in code:", ""]
            L += [f"- {_md(u['url'])} ({_md(u['repo'])})" for u in g["urls"][:MAX_URLS]] + [""]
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
            ["Name", "IPs", "CNAME", "CDN", "Found by", "First seen"],
            [[h["name"] + (" (wildcard)" if h["wildcard"] else ""), ", ".join(h["ips"]), ", ".join(h["cname"]),
              h["cdn"], ", ".join(h["sources"]), h.get("first_seen", "")] for h in s["hosts"]])
    runs, events = _history_rows(s)
    if len(runs) > 1:
        L += ["## History", ""] + _md_table(["Run", "Started", "Profile", "New", "Changed", "Gone"], runs)
        if events:
            L += _md_table(["Run", "Date", "Event", "What", "Asset"], events[:100])
    L += ["## Stages", ""] + _md_table(["Tool", "Status", "Detail", "Seconds"],
                                       [[st["name"], st["status"], st["detail"], st["seconds"]] for st in s["stages"]])
    return "\n".join(L)


# ----------------------------------------------------------------- HTML ----

CSS = """
:root{--bg:#fff;--fg:#1c1e21;--muted:#62676d;--line:#dfe2e6;--card:#f5f6f8;--accent:#0b62d6;--new:#0a7a3d}
@media(prefers-color-scheme:dark){:root{--bg:#15171a;--fg:#e4e6ea;--muted:#9aa0a8;--line:#30343a;--card:#1e2126;--accent:#6aa9ff;--new:#4cc38a}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
.top{position:sticky;top:0;z-index:5;background:var(--bg);border-bottom:1px solid var(--line);padding:10px 20px;
display:flex;flex-wrap:wrap;align-items:center;gap:4px 18px}
.top h1{font-size:18px;margin:0}.top .meta{flex:1 1 260px}.scope{word-break:break-word}
.layout{display:flex;align-items:flex-start}
nav{position:sticky;top:var(--top,60px);flex:none;width:240px;padding:12px 8px;max-height:calc(100vh - var(--top,60px));overflow:auto}
nav a{display:flex;justify-content:space-between;gap:8px;padding:6px 10px;border-radius:6px;color:var(--fg)}
nav a:hover{background:var(--card);text-decoration:none}nav a.on{background:var(--accent);color:#fff}
nav a.miss{opacity:.4}nav .n{color:var(--muted);font-size:12px}nav a.on .n,nav a.on .plus{color:#fff}
.plus{color:var(--new);font-size:12px;font-weight:600;margin-left:6px}
main{flex:1;min-width:0;max-width:1240px;padding:0 24px 48px}
.js section.tab{display:none}.js section.tab.on{display:block}
h2{font-size:17px;margin:20px 0 8px;padding-bottom:4px;border-bottom:1px solid var(--line)}
h3.sub{font-size:14px;margin:22px 0 6px}
.meta,.note{color:var(--muted);font-size:13px}.warn{color:#c2410c;font-weight:600}
.cards{display:flex;flex-wrap:wrap;gap:10px;margin:16px 0}
.card{background:var(--card);border-radius:8px;padding:10px 16px;min-width:130px;color:var(--fg)}
a.card:hover{text-decoration:none;outline:1px solid var(--accent)}
.card b{display:block;font-size:22px}.card span{color:var(--muted);font-size:12px}
.wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:13px}
th,td{text-align:left;padding:6px 10px;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:break-word}
td a{overflow-wrap:anywhere}section.tab{scroll-margin-top:var(--top,60px)}
th{color:var(--muted);font-weight:600;white-space:nowrap}a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
tr.f,tr.p{display:none}
.tag{display:inline-block;background:var(--card);border:1px solid var(--line);border-radius:10px;padding:0 8px;margin:0 4px 2px 0;font-size:12px}
.new{color:var(--new);font-weight:600}
.sev{display:inline-block;white-space:nowrap;border-radius:4px;padding:0 8px;font-size:12px;font-weight:600;color:#fff;background:#6b7280}
.sev.critical{background:#9f1239}.sev.high{background:#c2410c}.sev.medium{background:#a16207}.sev.low{background:#1d6fb8}
.sevs{display:flex;flex-wrap:wrap;gap:8px 16px}
#filter{flex:0 1 380px;padding:7px 10px;border:1px solid var(--line);border-radius:6px;
background:var(--bg);color:var(--fg);font:inherit}ul{margin:4px 0 12px;padding-left:20px}
img.shot{width:160px;border:1px solid var(--line);border-radius:4px;display:block}
details{margin:8px 0}summary{cursor:pointer;color:var(--muted)}
th.sort{cursor:pointer;user-select:none}th.sort:hover{color:var(--fg)}th.asc:after{content:" \\25B2"}th.desc:after{content:" \\25BC"}
input.tf{display:block;width:240px;padding:4px 8px;margin:0 0 4px;border:1px solid var(--line);border-radius:6px;
background:var(--bg);color:var(--fg);font:inherit;font-size:12px}
.pager{display:flex;align-items:center;gap:10px;margin:6px 0 14px;font-size:12px;color:var(--muted)}
.pager button{padding:3px 10px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--fg);
font:inherit;cursor:pointer}.pager button:disabled{opacity:.4;cursor:default}
.gallery{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:12px}
.gallery figure{margin:0;background:var(--card);border-radius:8px;padding:8px;font-size:12px;word-break:break-all}
.gallery img{width:100%;border:1px solid var(--line);border-radius:4px;display:block;margin-bottom:6px}
details.host{border:1px solid var(--line);border-radius:8px;padding:6px 12px}details.host[open]{padding-bottom:12px}
details.host>summary{color:var(--fg);font-weight:600}details.host h3{font-size:13px;margin:12px 0 4px;color:var(--muted)}
details.host img.shot{width:260px;margin:8px 0}.count{font-weight:400;color:var(--muted);margin-left:8px;font-size:12px}
.done{opacity:.55}
@media(max-width:800px){.layout{display:block}nav{position:static;width:auto;max-height:none;display:flex;
overflow-x:auto;padding:6px;border-bottom:1px solid var(--line)}nav a{white-space:nowrap}main{padding:0 12px 32px}
.top{position:static}}
@media print{nav,#filter,.pager,input.tf{display:none}.top{position:static}.layout{display:block}
.js section.tab{display:block}tr.p:not(.f){display:table-row}}
"""


# Static script, no target data. Sections show one at a time, chosen by the
# URL hash so the back button and copied links work. A row is shown when it
# contains both the page-wide search text and its own table's filter text;
# matching rows are shown 50 at a time. While searching, each tab's count
# becomes its number of matches. Clicking a column heading sorts by it
# (numbers as numbers), clicking again reverses.
FILTER_JS = """
document.documentElement.classList.add('js');
var PAGE = 50;
var search = document.getElementById('filter');
var tabs = Array.prototype.slice.call(document.querySelectorAll('section.tab'));
function show(id) {
  var cur = tabs.some(function (s) { return s.id === id; }) ? id : (tabs[0] && tabs[0].id);
  tabs.forEach(function (s) { s.classList.toggle('on', s.id === cur); });
  document.querySelectorAll('nav a').forEach(function (a) {
    a.classList.toggle('on', a.getAttribute('href') === '#' + cur);
  });
}
function route() { show(location.hash.slice(1)); window.scrollTo(0, 0); }
function measure() {
  document.documentElement.style.setProperty('--top', document.querySelector('.top').offsetHeight + 'px');
}
window.addEventListener('hashchange', route);
window.addEventListener('resize', measure);
window.addEventListener('load', function () { window.scrollTo(0, 0); });
function paginate(table) {
  var rows = Array.prototype.filter.call(table.tBodies[0].rows, function (tr) { return !tr.classList.contains('f'); });
  var pages = Math.max(1, Math.ceil(rows.length / PAGE));
  var p = Math.max(0, Math.min(table.page || 0, pages - 1));
  table.page = p;
  rows.forEach(function (tr, i) { tr.classList.toggle('p', i < p * PAGE || i >= (p + 1) * PAGE); });
  var bar = table.pager;
  if (!bar) return;
  bar.style.display = rows.length > PAGE ? '' : 'none';
  bar.children[1].textContent = 'showing ' + (p * PAGE + 1) + '\\u2013' + Math.min(rows.length, (p + 1) * PAGE)
    + ' of ' + rows.length;
  bar.children[0].disabled = p === 0;
  bar.children[2].disabled = p >= pages - 1;
}
document.querySelectorAll('table').forEach(function (table) {
  if (table.tBodies[0].rows.length <= PAGE) return;
  var bar = document.createElement('div');
  bar.className = 'pager';
  ['\\u2039 Prev', '', 'Next \\u203a'].forEach(function (label, i) {
    var el = document.createElement(i === 1 ? 'span' : 'button');
    el.textContent = label;
    if (i !== 1) {
      el.type = 'button';
      el.addEventListener('click', function () { table.page += i ? 1 : -1; paginate(table); });
    }
    bar.appendChild(el);
  });
  table.parentNode.parentNode.insertBefore(bar, table.parentNode.nextSibling);
  table.pager = bar;
});
function apply() {
  var q = search.value.toLowerCase();
  var hits = {};
  function hit(el) { var s = el.closest('section.tab'); if (s) hits[s.id] = (hits[s.id] || 0) + 1; }
  document.querySelectorAll('table').forEach(function (table) {
    var box = table.parentNode.previousElementSibling;
    var own = box && box.className === 'tf' ? box.value.toLowerCase() : '';
    var inCard = table.closest('details.host');
    Array.prototype.forEach.call(table.tBodies[0].rows, function (tr) {
      var text = tr.textContent.toLowerCase();
      var miss = text.indexOf(q) === -1 || text.indexOf(own) === -1;
      tr.classList.toggle('f', miss);
      if (q && !miss && !inCard) hit(tr);
    });
    table.page = 0;
    paginate(table);
  });
  document.querySelectorAll('details.host').forEach(function (d) {
    var miss = q && d.textContent.toLowerCase().indexOf(q) === -1;
    d.style.display = miss ? 'none' : '';
    if (q && !miss) { d.open = true; hit(d); }
  });
  if (q) document.querySelectorAll('details:not(.host)').forEach(function (d) { d.open = true; });
  document.querySelectorAll('nav a').forEach(function (a) {
    var id = a.getAttribute('href').slice(1), n = a.querySelector('.n');
    if (n) n.textContent = q ? (hits[id] || 0) : n.getAttribute('data-n');
    a.classList.toggle('miss', !!q && !hits[id]);
  });
  var cur = document.querySelector('section.tab.on');
  // The overview only samples each list, so a search started there moves on
  // to the first tab with matches; so does one whose tab has none.
  if (q && cur && (cur.id === 'overview' || !hits[cur.id])) {
    var first = tabs.filter(function (s) { return s.id !== 'overview' && hits[s.id]; })[0];
    if (first) { history.replaceState(null, '', '#' + first.id); show(first.id); }
  }
}
search.addEventListener('input', apply);
document.querySelectorAll('input.tf').forEach(function (box) { box.addEventListener('input', apply); });
document.querySelectorAll('th.sort').forEach(function (th) {
  th.addEventListener('click', function () {
    var table = th.closest('table'), body = table.tBodies[0];
    var col = Array.prototype.indexOf.call(th.parentNode.children, th);
    var down = th.classList.contains('asc');
    th.parentNode.querySelectorAll('th').forEach(function (o) { o.classList.remove('asc', 'desc'); });
    th.classList.add(down ? 'desc' : 'asc');
    var rows = Array.prototype.slice.call(body.rows);
    rows.sort(function (a, b) {
      var x = a.children[col].textContent.trim(), y = b.children[col].textContent.trim();
      var n = parseFloat(x), m = parseFloat(y);
      var r = !isNaN(n) && !isNaN(m) && n !== m ? n - m : x.localeCompare(y);
      return down ? -r : r;
    });
    rows.forEach(function (tr) { body.appendChild(tr); });
    table.page = 0;
    paginate(table);
  });
});
measure();
route();
apply();
"""


def _e(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _link(url: str) -> str:
    """Link only real http(s) URLs so a value like javascript:... is never clickable."""
    if str(url).lower().startswith(("http://", "https://")):
        return f'<a href="{_e(url)}" rel="noopener noreferrer" target="_blank">{_e(url)}</a>'
    return _e(url)


def _table(headers: list[str], rows: list[list[str]]) -> str:
    """Cells must already be escaped HTML. Columns sort on a click; a table
    long enough to need it gets its own filter box."""
    head = "".join(f'<th class="sort" title="Sort">{_e(h)}</th>' for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    box = '<input class="tf" type="search" placeholder="Filter this table" aria-label="Filter this table">' \
        if len(rows) > 8 else ""
    return f'{box}<div class="wrap"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def _tags(items) -> str:
    return "".join(f'<span class="tag">{_e(i)}</span>' for i in items)


def _sev(f: dict) -> str:
    return (f'<span class="sev {_e(f["severity"]) if f["severity"] in SEVERITY_ORDER else "unknown"}">'
            f'{_e(f["severity"])}</span>')


def _shot(path: str) -> str:
    src = _e(quote(path))
    return f'<a href="{src}"><img class="shot" loading="lazy" src="{src}" alt=""></a>' if path else ""


def _host_card(c: dict, opened: bool = False) -> str:
    """One host: what it is, what runs on it and every lead that points at it."""
    open_findings = [f for f in c["findings"] if not f.get("reviewed")]
    bits = [f"{len(c['services'])} web", f"{len(c['ports'])} open port{'' if len(c['ports']) == 1 else 's'}"]
    if c["findings"]:
        bits.append(f"{len(c['findings'])} findings")
    if c["urls"]:
        bits.append(f"{len(c['urls'])} endpoints")
    worst = _sev(open_findings[0]) + " " if open_findings else ""
    P = [f'<details class="host"{" open" if opened else ""}><summary>{worst}{_e(c["name"])}<span class="count">{_e(" · ".join(bits))}</span></summary>']
    facts = [("Addresses", ", ".join(c["ips"])), ("CNAME", ", ".join(c["cname"])), ("CDN", c["cdn"]),
             ("First seen", c["first_seen"])]
    P.append('<div class="note">' + " &middot; ".join(f"{_e(k)}: {_e(v)}" for k, v in facts if v) + "</div>")
    for h in c["services"]:
        P.append(_shot(h["screenshot"]))
    if c["services"]:
        P.append("<h3>Web services</h3>" + _table(["URL", "Status", "Title", "Server", "Technologies"], [
            [_link(h["url"]), _e(h["status"]), _e(h["title"]), _e(h["webserver"]),
             _tags(dict.fromkeys(h["tech"] + h["whatweb"]))] for h in c["services"]]))
    if c["ports"]:
        P.append("<h3>Open ports</h3>" + _table(["IP", "Port", "Service"], [
            [_e(p["ip"]), _e(f"{p['port']}/{p['proto']}"), _e(_service(p))] for p in c["ports"]]))
    if c["findings"]:
        P.append("<h3>Findings</h3>" + _table(["Severity", "Finding", "Matched at"], [
            [_sev(f), _e(f["name"]) + (" (reviewed)" if f.get("reviewed") else ""), _link(f["matched_at"])]
            for f in c["findings"]]))
    if c["attention"]:
        P.append("<h3>Worth a manual look</h3>" + _table(["Item", "Why"], [
            [_link(a["item"]), _e(a["why"]) + (" (reviewed)" if a.get("reviewed") else "")] for a in c["attention"]]))
    if c["secrets"]:
        P.append("<h3>Possible secrets in JavaScript</h3>" + _table(["Type", "Value", "File"], [
            [_e(x["type"]), _e(x["value"]), _link(x["file"])] for x in c["secrets"]]))
    if c["urls"]:
        P.append("<h3>Interesting endpoints</h3>" + _table(["Tags", "Example URL", "Status"], [
            [_tags(u["tags"]), _link(u["example"]), _e(_status(u))] for u in c["urls"][:50]]))
        if len(c["urls"]) > 50:
            P.append(f'<p class="note">{len(c["urls"]) - 50} more in the full table below.</p>')
    if c["params"]:
        P.append("<h3>Hidden parameters</h3>" + _table(["URL", "Parameters"], [
            [_link(p["url"]), _tags(p["params"])] for p in c["params"]]))
    if c["paths"]:
        P.append("<h3>Paths found by ffuf</h3>" + _table(["URL", "Status", "Length"], [
            [_link(p["url"]), _e(p["status"]), _e(p["length"])] for p in c["paths"][:50]]))
    return "".join(P) + "</details>"


MAX_HOST_CARDS = 300

# Which tab a kind of new asset is shown in, for the "+N" next to the tab.
NEW_TAB = {"finding": "findings", "attention": "leads", "url": "leads", "param": "leads", "path": "leads",
           "host": "infra", "network": "infra", "port": "ports", "http": "web", "secret": "js",
           "js_endpoint": "js", "git_secret": "github", "repo": "github", "bucket": "github"}
TAB_TITLES = {"findings": "Findings", "leads": "Leads", "hosts": "Hosts", "web": "Web", "ports": "Ports",
              "js": "JavaScript", "github": "GitHub", "infra": "Infrastructure", "history": "History"}


def _sub(title: str) -> str:
    return f'<h3 class="sub">{_e(title)}</h3>'


def _overview(s: dict, tab_ids: set[str]) -> str:
    c, d = s["counts"], s["diff"]
    scope = s["scope"] or "none"
    rules = scope.split(", ")
    P = [f'<p class="meta">Targets: {_e(", ".join(s["targets"]) or "none")}<br>'
         + (f'Scope: {_e(scope)}</p>' if len(scope) <= 200 else
            f'</p><details><summary>Scope ({len(rules)} rules)</summary><p class="meta scope">{_e(scope)}</p></details>')]
    cards = [("findings", "nuclei findings", "findings"), ("subdomains", "Subdomains", "infra"),
             ("resolved", "Resolving", "infra"), ("open_ports", "Open ports", "ports"),
             ("live", "Live web services", "web"), ("urls", "URLs collected", "leads"),
             ("interesting_urls", "Interesting endpoints", "leads"), ("paths", "Fuzzed paths", "leads"),
             ("repos", "GitHub repositories", "github"), ("git_secrets", "Secrets in GitHub", "github"),
             ("buckets", "Buckets in code", "github")]
    P.append('<div class="cards">')
    for key, label, tab in cards:
        value = c.get(key, 0)
        if not value and key != "findings":
            continue
        inner = f"<b>{_e(value)}</b><span>{_e(label)}</span>"
        P.append(f'<a class="card" href="#{tab}">{inner}</a>' if tab in tab_ids else f'<div class="card">{inner}</div>')
    P.append("</div>")

    P.append(_sub("New since last run"))
    if d["first_run"]:
        P.append('<p class="note">First run for this workspace: everything in this report is the baseline. '
                 "Later runs list only what changed.</p>")
    elif not d["total_new"]:
        P.append('<p class="note">Nothing new.</p>')
    else:
        for kind, label in DIFF_KINDS:
            items = d["new"].get(kind, [])
            if items:
                tab = NEW_TAB.get(kind)
                more = (f'<li class="note">and {len(items) - 10} more'
                        + (f', see <a href="#{tab}">{_e(TAB_TITLES[tab])}</a>' if tab in tab_ids else "")
                        + "</li>") if len(items) > 10 else ""
                P.append(f'<p class="new">New {_e(label)} ({len(items)})</p><ul>'
                         + "".join(f"<li>{_link(i)}</li>" for i in items[:10]) + more + "</ul>")
        if d["changed"]:
            P.append('<p class="new">Changed web services</p>' + _table(["URL", "What changed"], [
                [_link(x["url"]), _e("; ".join(x["changes"]))] for x in d["changed"]]))
        for g in d["groups"]:
            more = f'<li class="note">and {len(g["items"]) - 10} more</li>' if len(g["items"]) > 10 else ""
            P.append(f'<p class="new">{_e(g["label"])} ({len(g["items"])})</p><ul>'
                     + "".join(f"<li>{_link(i)}</li>" for i in g["items"][:10]) + more + "</ul>")

    open_findings = [f for f in s["findings"] if not f.get("reviewed")]
    if open_findings:
        by_sev = {sev: sum(1 for f in open_findings if f["severity"] == sev) for sev in SEVERITY_ORDER}
        P.append(_sub("Findings by severity") + '<div class="sevs">' + "".join(
            f'<a href="#findings">{_sev({"severity": sev})} {n}</a>' for sev, n in by_sev.items() if n) + "</div>")
    todo = [a for a in s["attention"] if not a.get("reviewed")]
    if todo:
        P.append(_sub("Worth a manual look") + _table(["Item", "Why"], [[_link(a["item"]), _e(a["why"])]
                                                                       for a in todo[:10]]))
        if len(todo) > 10:
            P.append(f'<p class="note"><a href="#leads">All {len(todo)} in Leads</a></p>')
    trouble = [st for st in s["stages"] if st["status"] not in ("ok", "skipped")]
    if trouble:
        P.append(_sub("Stages that did not finish") + _table(["Tool", "Status", "Detail"], [
            [_e(st["name"]), _e(st["status"]), _e(st["detail"])] for st in trouble]))
    return "".join(P)


def _leads(s: dict) -> str:
    P = []
    todo = [a for a in s["attention"] if not a.get("reviewed")]
    done = [a for a in s["attention"] if a.get("reviewed")]
    if s["attention"]:
        P.append(_sub("Worth a manual look"))
        if todo:
            P.append(_table(["Item", "Why"], [[_link(a["item"]), _e(a["why"])] for a in todo]))
        P.append('<p class="note">Checked one? <code>python3 -m reconwatch -n '
                 f'{_e(s["workspace"])} --reviewed ITEM</code> moves it out of this list in later reports.</p>')
        if done:
            P.append(f'<details class="done"><summary>{len(done)} reviewed</summary>' + _table(
                ["Item", "Why"], [[_link(a["item"]), _e(a["why"])] for a in done]) + "</details>")
    if s["urls"]:
        P.append(_sub("Interesting endpoints") + '<p class="note">Parameter and path names that hint at a bug '
                 "class. These are leads for manual testing, not findings.</p>" + _table(
                     ["Tags", "Example URL", "Status", "Sources"],
                     [[_tags(u["tags"]), _link(u["example"]), _e(_status(u)), _e(", ".join(u["sources"]))]
                      for u in s["urls"][:MAX_URLS]]))
        if len(s["urls"]) > MAX_URLS:
            P.append(f'<p class="note">{len(s["urls"]) - MAX_URLS} more in summary.json.</p>')
    if s["params"]:
        P.append(_sub("Hidden parameters (arjun)") + '<p class="note">Parameters these endpoints react to '
                 "although no collected URL uses them.</p>" + _table(["URL", "Parameters", "Hints"], [
                     [_link(p["url"]), _tags(p["params"]), _tags(p["tags"])] for p in s["params"]]))
    if s["paths"]:
        P.append(_sub("Content discovery (ffuf)") + _table(["URL", "Status", "Length"], [
            [_link(p["url"]), _e(p["status"]), _e(p["length"])] for p in s["paths"]]))
    return "".join(P)


def _web(s: dict) -> str:
    P = []
    shots = [h for h in s["live"] if h["screenshot"]]
    if shots:
        P.append(f'<details{" open" if len(shots) <= 12 else ""}><summary>{len(shots)} screenshots</summary>'
                 '<div class="gallery">' + "".join(
                     f'<figure>{_shot(h["screenshot"])}<figcaption>{_link(h["url"])}<br>{_e(h["status"])} '
                     f'{_e(h["title"][:80])}</figcaption></figure>' for h in shots) + "</div></details>")
    rows = []
    for h in s["live"]:
        url = _link(h["url"]) + (f'<div class="note">&rarr; {_e(h["final_url"])}</div>' if h["final_url"] else "")
        rows.append([url, _e(h["status"]), _e(h["title"]), _e(h["webserver"]),
                     _tags(dict.fromkeys(h["tech"] + h["whatweb"])),
                     _e(h["ip"]) + (f' <span class="tag">{_e(h["cdn"])}</span>' if h["cdn"] else ""),
                     _e(h.get("first_seen", ""))])
    P.append(_table(["URL", "Status", "Title", "Server", "Technologies", "IP", "First seen"], rows))
    return "".join(P)


def _javascript(s: dict) -> str:
    P = [f'<p class="note">{_e(s["js"]["files"])} files read, {len(s["js"]["endpoints"])} endpoints found '
         "in them.</p>"]
    if s["js"]["secrets"]:
        P.append(_sub("Possible secrets") + '<p class="note">Shown shortened. Open the file to confirm before '
                 "reporting.</p>" + _table(["Type", "Value", "File"], [
                     [_e(x["type"]), _e(x["value"]), _link(x["file"])] for x in s["js"]["secrets"]]))
    if s["js"]["endpoints"]:
        P.append(_sub("Endpoints") + _table(["Endpoint"], [[_e(e)] for e in s["js"]["endpoints"][:MAX_URLS]]))
    return "".join(P)


def _github(s: dict) -> str:
    g = s["github"]
    P = [f'<p class="note">{_e(g["repos"])} public repositories, {_e(g["scanned"])} '
         f'scanned: {len(g["secrets"])} possible secrets ({_e(g["verified"])} verified), '
         f'{len(g["buckets"])} buckets, {len(g["urls"])} in-scope URLs.'
         + (f' {_e(g["hidden"])} likely false positives (lockfile checksums, image data, example keys) '
            'left out; the scanners\' ones are listed under github.noise in summary.json.'
            if g.get("hidden") else "") + '</p>']
    if g["secrets"]:
        P.append(_sub("Possible secrets") + '<p class="note">Shown shortened. Verify, then rotate and report '
                 "before anything else.</p>" + _table(["Detector", "Value", "Verified", "Where"], [
                     [_e(x["detector"]), _e(x["value"]),
                      '<span class="sev high">verified</span>' if x["verified"] else "",
                      _link(x["link"]) if x.get("link") else _e(f"{x['repo']}:{x['file']}")] for x in g["secrets"]]))
    if g["buckets"]:
        P.append(_sub("Cloud storage buckets") + '<p class="note">Referenced in code; check each for public '
                 "access.</p>" + _table(["Bucket", "Kind", "Repo", "File"], [
                     [_e(b["name"]), _e(b["kind"]), _e(b["repo"]), _e(b["file"])] for b in g["buckets"]]))
    if g["urls"]:
        P.append(_sub("In-scope URLs found in code") + _table(
            ["URL", "Repo"], [[_link(u["url"]), _e(u["repo"])] for u in g["urls"][:MAX_URLS]]))
    return "".join(P)


def _infra(s: dict) -> str:
    P = []
    if s["hosts"]:
        P.append(_sub("All subdomains") + _table(
            ["Name", "IPs", "CNAME", "CDN", "Found by", "First seen"],
            [[_e(h["name"]) + (' <span class="tag">wildcard</span>' if h["wildcard"] else ""), _e(", ".join(h["ips"])),
              _e(", ".join(h["cname"])), _e(h["cdn"]), _tags(h["sources"]), _e(h.get("first_seen", ""))]
             for h in s["hosts"]]))
    if s["networks"]:
        P.append(_sub("Networks") + f'<p class="note">{_e(NETWORK_NOTE)}</p>' + _table(
            ["ASN", "Name", "Target addresses in it", "Announces"],
            [[_e(n["asn"]), _e(n["name"]),
              _e(", ".join(n["ips"][:10]) + (f" and {len(n['ips']) - 10} more" if len(n["ips"]) > 10 else "")),
              _e(_prefixes(n))] for n in s["networks"]]))
    if s["whois"]:
        P.append(_sub("Whois") + _table(["Subject", "Field", "Value"], [
            [_e(subject), _e(k), _e(", ".join(v) if isinstance(v, list) else v)]
            for subject, info in s["whois"].items() for k, v in info.items()]))
    if s["reverse_dns"]:
        P.append(_sub("Reverse DNS") + _table(["IP", "Names"], [
            [_e(ip), _e(", ".join(names))] for ip, names in s["reverse_dns"].items()]))
    return "".join(P)


def _history(s: dict) -> str:
    P = []
    runs, events = _history_rows(s)
    if len(runs) > 1:
        P.append('<p class="note">What each run reported. The events list keeps every change, so an asset\'s '
                 "past is still here after the diff has moved on.</p>"
                 + _table(["Run", "Started", "Profile", "New", "Changed", "Gone"], [[_e(c) for c in r] for r in runs]))
        if events:
            P.append(_sub("Recent events") + _table(
                ["Run", "Date", "Event", "What", "Asset"], [[_e(c) for c in e] for e in events]))
    P.append(_sub("Stages") + _table(["Tool", "Status", "Detail", "Seconds"], [
        [_e(st["name"]), _e(st["status"]), _e(st["detail"]), _e(st["seconds"])] for st in s["stages"]]))
    return "".join(P)


def render_html(s: dict) -> str:
    """One page with a tab per section. Every section is in the HTML; the
    script shows one at a time, and without it (or when printing) they stack."""
    d = s["diff"]
    new = {}
    if not d["first_run"]:
        for kind, items in d["new"].items():
            if NEW_TAB.get(kind):
                new[NEW_TAB[kind]] = new.get(NEW_TAB[kind], 0) + len(items)
        if d["changed"]:
            new["web"] = new.get("web", 0) + len(d["changed"])
    hosts = host_view(s)
    g = s["github"]
    todo = [a for a in s["attention"] if not a.get("reviewed")]
    runs, _ = _history_rows(s)

    # (id, nav title, heading, count or None, body). Built lazily: a section
    # that would be empty is left out of both the nav and the page.
    sections: list[tuple[str, str, str, int | None, str]] = []

    def add(sid: str, count: int | None, body, heading: str = "") -> None:
        sections.append((sid, TAB_TITLES[sid], heading or TAB_TITLES[sid], count, body()))

    if s["findings"]:
        add("findings", len(s["findings"]), lambda: (
            '<p class="note">nuclei template matches. Confirm each one by hand before reporting it.</p>' + _table(
                ["Severity", "Finding", "Matched at", "Template"], [
                    [_sev(f),
                     _e(f["name"]) + (f'<div class="note">{_e(f["description"][:300])}</div>' if f["description"] else ""),
                     _link(f["matched_at"]), _e(f["template"]) + (" (reviewed)" if f.get("reviewed") else "")]
                    for f in sorted(s["findings"], key=lambda f: bool(f.get("reviewed")))])), "Findings (nuclei)")
    if s["attention"] or s["urls"] or s["params"] or s["paths"]:
        add("leads", len(todo) + len(s["urls"]) + len(s["params"]) + len(s["paths"]), lambda: _leads(s))
    if hosts:
        add("hosts", len(hosts), lambda: (
            '<p class="note">Everything known about one host in one place: services, ports, findings and leads. '
            "Most interesting first.</p>"
            + "".join(_host_card(c, opened=len(hosts) <= 3) for c in hosts[:MAX_HOST_CARDS])
            + (f'<p class="note">{len(hosts) - MAX_HOST_CARDS} more hosts are listed under '
               '<a href="#infra">Infrastructure</a>.</p>' if len(hosts) > MAX_HOST_CARDS else "")), "By host")
    if s["live"]:
        add("web", len(s["live"]), lambda: _web(s), "Live web services")
    if s["ports"]:
        add("ports", len(s["ports"]), lambda: _table(["IP", "Port", "Service", "First seen"], [
            [_e(p["ip"]), _e(f"{p['port']}/{p['proto']}"), _e(_service(p)), _e(p.get("first_seen", ""))]
            for p in s["ports"]]), "Open ports")
    if s["js"]["files"]:
        add("js", len(s["js"]["secrets"]) + len(s["js"]["endpoints"]), lambda: _javascript(s))
    if g["repos"]:
        add("github", len(g["secrets"]) + len(g["buckets"]) + len(g["urls"]), lambda: _github(s),
            "GitHub OSINT")
    if s["hosts"] or s["networks"] or s["whois"] or s["reverse_dns"]:
        add("infra", len(s["hosts"]), lambda: _infra(s))
    add("history", len(runs) if len(runs) > 1 else None, lambda: _history(s))
    tab_ids = {sid for sid, *_ in sections}
    sections.insert(0, ("overview", "Overview", "Overview", None, _overview(s, tab_ids)))

    nav = []
    for sid, title, _, count, _ in sections:
        plus = f'<span class="plus">+{_e(new[sid])}</span>' if new.get(sid) else ""
        n = f'<span class="n" data-n="{_e(count)}">{_e(count)}</span>' if count is not None else ""
        nav.append(f'<a href="#{sid}"><span>{_e(title)}{plus}</span>{n}</a>')
    head = [f"<h1>Recon report: {_e(s['workspace'])}</h1>",
            f'<div class="meta">Run #{_e(s["run_id"])} &middot; started {_e(s["started"])} &middot; '
            f'{_e(s["duration_seconds"])} s &middot; profile {_e(s["profile"])} &middot; reconwatch {_e(s["version"])}'
            "</div>",
            '<input id="filter" type="search" placeholder="Search every tab (host, status, tag, technology...)" '
            'aria-label="Search every tab">']
    if s["interrupted"]:
        head.insert(2, '<p class="warn">This run was interrupted. Results are partial.</p>')
    body = "\n".join(f'<section class="tab" id="{sid}"><h2>{_e(heading)}</h2>{html_}</section>'
                     for sid, _, heading, _, html_ in sections)
    return ('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            f"<title>Recon report: {_e(s['workspace'])}</title><style>{CSS}</style></head><body>"
            f'<header class="top">{"".join(head)}</header><div class="layout"><nav>{"".join(nav)}</nav>'
            f"<main>{body}</main></div><script>{FILTER_JS}</script></body></html>\n")


def write_reports(outdir: Path, summary: dict) -> dict[str, Path]:
    paths = {"json": outdir / "summary.json", "markdown": outdir / "report.md", "html": outdir / "report.html"}
    paths["json"].write_text(json.dumps(summary, indent=2) + "\n")
    paths["markdown"].write_text(render_markdown(summary) + "\n")
    paths["html"].write_text(render_html(summary))
    return paths
