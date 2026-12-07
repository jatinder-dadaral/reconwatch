"""Stages that look at the target's services: ports, web probing, technology
fingerprinting, URL collection, endpoint liveness, content and parameter
discovery, and screenshots.

gau is passive (it queries archives, not the target); every other tool here
sends traffic to the target and only ever receives hosts and URLs that passed
the scope check.
"""

from __future__ import annotations

import ipaddress
import json
import re
import secrets
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from . import runner
from .context import Ctx, as_list, iter_lines, read_jsonl, write_lines

WEB_PORTS = {81, 591, 3000, 4443, 5000, 7001, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000, 9090, 9443}
STATIC_EXT = ("png", "jpg", "jpeg", "gif", "svg", "ico", "css", "woff", "woff2", "ttf", "eot",
              "otf", "mp4", "mp3", "webp", "avi", "mov")

# ----------------------------------------------------------------- nmap ----

def parse_nmap_xml(path: Path) -> dict[str, dict]:
    """Open ports from nmap XML. Reads host by host, so a scan that was
    interrupted (truncated XML) still gives the hosts finished before it."""
    ports: dict[str, dict] = {}
    if not path.exists():
        return ports
    try:
        for _, el in ET.iterparse(path, events=("end",)):
            if el.tag != "host":
                continue
            addr = next((a.get("addr") for a in el.findall("address")
                         if a.get("addrtype") in ("ipv4", "ipv6")), None)
            for p in el.findall("ports/port"):
                state = p.find("state")
                if addr is None or state is None or state.get("state") != "open":
                    continue
                svc = p.find("service")
                info = svc.attrib if svc is not None else {}
                get = lambda k, info=info: info.get(k, "")     # noqa: E731
                ports[f"{addr}:{p.get('portid')}/{p.get('protocol')}"] = {
                    "ip": addr, "port": int(p.get("portid")), "proto": p.get("protocol"),
                    "service": get("name"), "product": get("product"),
                    "version": get("version"), "tunnel": get("tunnel"),
                }
            el.clear()
    except ET.ParseError:
        pass
    return ports


def top_ports(ctx: Ctx, count: int) -> str:
    """nmap's list of the `count` most common ports, so naabu looks at exactly
    what nmap would have. Empty if nmap is not installed."""
    nmap = ctx.bins.get("nmap")
    if not nmap:
        return ""
    out = ctx.outdir / "top_ports.gnmap"
    ctx.run([nmap, "-oG", "-", "-v", "--top-ports", str(count)], stdout_file=out, timeout=60, quiet=True)
    found = re.search(r"TCP\(\d+;([0-9,-]+)\)", out.read_text(errors="replace") if out.exists() else "")
    return found.group(1) if found else ""


def nmap_stage(ctx: Ctx) -> None:
    """Port scan in two steps: naabu finds the open ports quickly, then nmap
    identifies the services on those ports only. Without naabu, nmap does both."""
    naabu = ctx.tool("naabu")
    nmap = ctx.tool("nmap")
    if not naabu and not nmap:
        return
    ips: dict[str, None] = {}
    skipped_cdn = 0
    for ip in ctx.ips:
        ips.setdefault(ip)
    for name, h in ctx.hosts.items():
        if not ctx.probeable(name):
            continue
        if h["cdn"]:
            skipped_cdn += 1      # scanning a CDN edge says nothing about the target
            continue
        for ip in h["ips"]:
            ips.setdefault(ip)
    # An excluded address is never scanned, even if an in-scope name points at it.
    targets = [ip for ip in ips
               if ipaddress.ip_address(ip).version == 4 and not ctx.scope.excludes.match(ip)]
    # Over the cap, addresses never scanned go first (those of names that are
    # new in this run ahead of the rest), then the others, oldest scan first:
    # new assets are always covered and everything else rotates.
    scanned = ctx.db.last_runs("nmap_scanned", ctx.run_id)
    new_ips = {ip for name, _ in ctx.db.new(ctx.run_id, "host") for ip in ctx.hosts.get(name, {}).get("ips", [])}
    targets.sort(key=lambda ip: (scanned.get(ip, 0), ip not in new_ips))
    fresh = sum(1 for ip in targets[: ctx.opts.max_ips] if ip not in scanned)
    over = max(0, len(targets) - ctx.opts.max_ips)
    targets = targets[: ctx.opts.max_ips]
    first = "naabu" if naabu else "nmap"
    if not targets:
        ctx.record(first, "skipped", "no IPv4 addresses to scan"
                   + (f" ({skipped_cdn} hosts are behind a CDN)" if skipped_cdn else ""))
        return
    notes = ""
    if skipped_cdn:
        notes += f", {skipped_cdn} CDN-fronted hosts not scanned"
    if over:
        notes += f", {over} IPs over --max-ips left for the next run"
    if scanned and fresh:
        notes += f", {fresh} scanned for the first time"
    ips_file = write_lines(ctx.outdir / "nmap_targets.txt", targets)
    opts = ctx.opts
    complete = True
    found: dict[str, set[int]] | None = None      # None: naabu did not run
    if naabu:
        spec = top_ports(ctx, opts.top_ports)
        out = ctx.outdir / "naabu.jsonl"
        res = ctx.run([naabu, "-list", str(ips_file), *(["-p", spec] if spec else
                                                        ["-top-ports", "100" if opts.top_ports <= 100 else "1000"]),
                       *(["-exclude-ports", opts.exclude_ports] if opts.exclude_ports else []),
                       "-json", "-o", str(out), "-silent", "-Pn", "-verify", "-rate", str(opts.port_rate),
                       "-disable-update-check"], timeout=opts.nmap_timeout * 60, quiet=True)
        found = {}
        for rec in read_jsonl(out):
            ip, port = str(rec.get("ip") or ""), rec.get("port")
            if ip in targets and isinstance(port, int):
                found.setdefault(ip, set()).add(port)
        complete = res.status == "ok"
        ctx.record("naabu", res.status, f"{sum(map(len, found.values()))} open ports on {len(found)} of "
                                        f"{len(targets)} IPs" + notes, res.seconds)
    nmap_ok = False
    if nmap and (found is None or found) and not ctx.stopped:
        out = ctx.outdir / "nmap.xml"
        cmd = [nmap, "-Pn", "-sV", "--version-light", "--open", "-T4", "--host-timeout", "15m", "-oX", str(out)]
        if found is None:
            cmd += ["--top-ports", str(opts.top_ports), "-iL", str(ips_file)]
            if opts.exclude_ports:
                cmd += ["--exclude-ports", opts.exclude_ports]
        else:
            # Only the ports naabu saw open, only on the addresses that have any.
            cmd += ["-p", ",".join(map(str, sorted(set().union(*found.values())))),
                    "-iL", str(write_lines(ctx.outdir / "nmap_service_targets.txt", sorted(found)))]
        res = ctx.run(cmd, timeout=opts.nmap_timeout * 60)
        ctx.ports = parse_nmap_xml(out)
        nmap_ok = res.status == "ok"
        complete = complete and nmap_ok
        on = len({p["ip"] for p in ctx.ports.values()})
        ctx.record("nmap", res.status, f"{len(ctx.ports)} open ports on {on} of {len(targets)} IPs" + notes
                   if found is None else f"services identified on {len(ctx.ports)} ports of {on} IPs", res.seconds)
    elif nmap:
        ctx.record("nmap", "skipped", "run was interrupted" if ctx.stopped else "naabu found no open ports")
    # Where nmap did not finish (or is not installed) the ports naabu found are
    # kept without a service name rather than lost.
    if found and not nmap_ok:
        for ip, ports in found.items():
            for port in ports:
                ctx.ports.setdefault(f"{ip}:{port}/tcp", {"ip": ip, "port": port, "proto": "tcp", "service": "",
                                                          "product": "", "version": "", "tunnel": ""})
    ctx.db.upsert(ctx.run_id, "port", ctx.ports)
    # A scan that was cut short only counts for the addresses it reported on.
    done = targets if complete else sorted({p["ip"] for p in ctx.ports.values()})
    ctx.db.upsert(ctx.run_id, "nmap_scanned", {ip: {} for ip in done})
    # A port is gone if it was open the last time its address was scanned and
    # a completed scan of that address no longer shows it.
    if complete:
        ctx.gone["port"] = [key for key, p, last in ctx.db.not_seen(ctx.run_id, "port", 1)
                            if p.get("ip") in scanned and p["ip"] in done and last >= scanned[p["ip"]]]


# ---------------------------------------------------- httpx + screenshots ----

def probe_candidates(ctx: Ctx) -> list[str]:
    """Hosts to probe on 80/443, plus host:port for other web-looking ports nmap found."""
    out: dict[str, None] = {}
    by_ip: dict[str, list[str]] = {}
    for name, h in sorted(ctx.hosts.items()):
        if ctx.probeable(name):
            out.setdefault(name)
            for ip in h["ips"]:
                by_ip.setdefault(ip, []).append(name)
    for ip in ctx.ips:
        out.setdefault(ip)
        by_ip.setdefault(ip, []).insert(0, ip)
    for item in ctx.extra_probe:
        out.setdefault(item)
    for p in ctx.ports.values():
        if p["proto"] != "tcp" or p["port"] in (80, 443):
            continue
        if "http" in p["service"] or p["tunnel"] == "ssl" or p["port"] in WEB_PORTS:
            for name in by_ip.get(p["ip"], [])[:25]:     # many names can share one IP
                host = f"[{name}]" if ":" in name else name
                out.setdefault(f"{host}:{p['port']}")
    # Web services on other ports that earlier runs found are probed again even
    # when nmap did not cover their address this time (it is capped and rotates).
    names = set(out)
    for url in ctx.db.last_runs("http"):
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError:
            continue
        if port and parts.hostname in names and ctx.scope.allows(url):
            out.setdefault(parts.netloc)
    return list(out)


HTTP_TRACKED = ("status", "title", "webserver", "tech")    # a change in any of these is reported


def parse_httpx(path: Path) -> list[dict]:
    hosts: dict[str, dict] = {}
    for rec in read_jsonl(path):
        url = rec.get("url")
        if not url or rec.get("failed"):
            continue
        final = rec.get("final_url") or ""
        status = rec.get("status_code")
        hosts[url] = {
            "url": url,
            "status": status if isinstance(status, int) else None,
            "title": str(rec.get("title") or "").strip(),
            "webserver": str(rec.get("webserver") or ""),
            "tech": sorted(set(as_list(rec.get("tech")))),
            "ip": str(rec.get("host_ip") or next(iter(as_list(rec.get("a"))), "") or rec.get("host") or ""),
            "cdn": str(rec.get("cdn_name") or ""),
            "final_url": final if final != url else "",
            "whatweb": [],
            "shot": str(rec.get("screenshot_path_rel") or ""),
        }
    return sorted(hosts.values(), key=lambda h: h["url"])


def probe_stage(ctx: Ctx) -> None:
    candidates = probe_candidates(ctx)
    if not candidates:
        for name in ("httpx", "screenshots"):
            if name in ctx.enabled:
                ctx.record(name, "skipped", "nothing resolved to probe")
        return
    cand_file = write_lines(ctx.outdir / "probe_candidates.txt", candidates)
    opts = ctx.opts

    # One httpx pass finds what answers and collects status, title, server and
    # technologies. With screenshots on, the same pass renders each page in
    # headless Chromium, so the header and rate limit apply to that as well.
    binary = ctx.tool("httpx")
    if not binary:
        if "screenshots" in ctx.enabled:
            ctx.record("screenshots", "skipped", "taken by httpx, which did not run")
        write_lines(ctx.outdir / "live_urls.txt", [])
        return
    store = ctx.outdir / "httpx_store"
    shots: list[str] = []
    if "screenshots" in ctx.enabled:
        if runner.find_chrome():
            shots = ["-screenshot", "-system-chrome", "-exclude-screenshot-bytes", "-exclude-headless-body",
                     "-store-response-dir", str(store)]
        else:
            ctx.record("screenshots", "missing", "needs Chromium: sudo apt install chromium")
    out = ctx.outdir / "httpx.jsonl"
    res = ctx.run([binary, "-l", str(cand_file), "-json", "-o", str(out), "-silent",
                   "-status-code", "-title", "-web-server", "-tech-detect", "-ip", "-cdn",
                   "-follow-redirects", "-rate-limit", str(opts.rate_limit),
                   "-threads", str(opts.threads), "-timeout", "10", "-retries", "1",
                   *shots, *ctx.headers("-H")], timeout=3600)
    # httpx follows redirects to show where a host leads, but only the
    # in-scope URL it was asked about is kept; a redirect target is never scanned.
    ctx.live = [h for h in parse_httpx(out) if ctx.scope.allows(h["url"])]
    for h in ctx.live:
        rel = h.pop("shot")
        if rel and ".." not in rel and (store / "screenshot" / rel).is_file():
            ctx.screenshots[h["url"].rstrip("/")] = f"httpx_store/screenshot/{rel}"
    ctx.record("httpx", res.status, f"{len(ctx.live)} live web services from {len(candidates)} candidates",
               res.seconds)
    if shots:
        ctx.record("screenshots", res.status, f"{len(ctx.screenshots)} screenshots of {len(ctx.live)} services")
    write_lines(ctx.outdir / "live_urls.txt", [h["url"] for h in ctx.live])
    ctx.db.upsert(ctx.run_id, "http", {
        h["url"]: {k: h[k] for k in ("status", "title", "webserver", "tech", "ip", "cdn", "final_url")}
        for h in ctx.live}, track=HTTP_TRACKED)
    if res.status == "ok":
        since = ctx.db.mark_done(ctx.run_id, "httpx")
        if since:
            ctx.gone["http"] = [url for url, _, _ in ctx.db.not_seen(ctx.run_id, "http", since)]


# -------------------------------------------------------------- whatweb ----

WHATWEB_NOISE = {"Country", "IP", "Title", "RedirectLocation", "UncommonHeaders", "HTML5", "Script"}


def parse_whatweb(path: Path) -> dict[str, list[str]]:
    """whatweb --log-json: a JSON array, one object per request."""
    if not path.exists():
        return {}
    text = path.read_text(errors="replace")
    try:
        records = json.loads(text)
    except json.JSONDecodeError:      # interrupted run leaves the array open
        records = []
        for line in text.splitlines():
            try:
                records.append(json.loads(line.strip().rstrip(",")))
            except json.JSONDecodeError:
                continue
    out: dict[str, list[str]] = {}
    for rec in records:
        if not isinstance(rec, dict) or not isinstance(rec.get("plugins"), dict):
            continue
        items = []
        for name, info in rec["plugins"].items():
            if name in WHATWEB_NOISE:
                continue
            detail = as_list(info.get("version")) or as_list(info.get("string")) if isinstance(info, dict) else []
            items.append(f"{name}[{', '.join(detail)[:80]}]" if detail else name)
        out.setdefault(str(rec.get("target", "")).rstrip("/"), sorted(items))
    return out


def whatweb_stage(ctx: Ctx) -> None:
    if not ctx.live:
        if "whatweb" in ctx.enabled:
            ctx.record("whatweb", "skipped", "no live web services")
        return
    binary = ctx.tool("whatweb")
    if not binary:
        return
    out = ctx.outdir / "whatweb.json"
    res = ctx.run([binary, "-i", str(ctx.outdir / "live_urls.txt"), "-a", "1", "--no-errors",
                   "--color=never", "--follow-redirect=same-site", "-t", "10",
                   f"--log-json={out}", *ctx.headers("-H")], timeout=1800)
    found = parse_whatweb(out)
    hits = 0
    for h in ctx.live:
        h["whatweb"] = found.get(h["url"].rstrip("/"), [])
        hits += bool(h["whatweb"])
    ctx.db.upsert(ctx.run_id, "tech", {h["url"]: {"plugins": h["whatweb"]} for h in ctx.live if h["whatweb"]})
    ctx.record("whatweb", res.status, f"fingerprinted {hits} of {len(ctx.live)} services", res.seconds)


# ------------------------------------------------------ URLs: gau, katana ----

# Parameter names worth testing by hand, grouped by the bug class they hint at.
PARAM_TAGS = {
    "idor": {"id", "uid", "user", "userid", "user_id", "account", "acct", "order_id", "orderid", "doc",
             "invoice", "profile", "customer", "pid", "number", "no", "key", "token"},
    "sqli": {"id", "cat", "category", "search", "q", "query", "sort", "order", "item", "news", "article",
             "pid", "report", "filter", "year", "month", "type", "keyword"},
    "lfi": {"file", "filename", "path", "page", "document", "folder", "root", "include", "inc", "dir",
            "download", "template", "view", "lang", "pg", "pdf", "load", "doc", "content", "layout"},
    "redirect/ssrf": {"url", "uri", "redirect", "redirect_uri", "redirect_url", "next", "return", "returnurl",
                      "return_url", "dest", "destination", "continue", "callback", "target", "goto", "link",
                      "image_url", "feed", "host", "domain", "site", "proxy", "out", "window"},
    "rce": {"cmd", "exec", "command", "execute", "ping", "code", "run", "process", "daemon"},
}
PATH_TAGS = [
    ("sensitive-file", re.compile(r"(?:\.(?:sql|bak|old|zip|tar|gz|tgz|7z|rar|env|config|conf|ini|log|db|sqlite"
                                  r"|pem|key|swp|ya?ml|inc)$|/\.git(?:/|$)|/\.svn(?:/|$)|/\.env|backup)", re.I)),
    ("api", re.compile(r"/(?:api|graphql|swagger|openapi|api-docs|rest|v[0-9]+)(?:/|$|\.)", re.I)),
    ("admin", re.compile(r"/(?:admin|administrator|dashboard|manage|manager|console|phpmyadmin|wp-admin|cpanel)"
                         r"(?:/|$|\.)", re.I)),
    # Whole words only: "sso" must not match "associate", nor "reset" "preset".
    ("auth", re.compile(r"(?<![a-z0-9])(?:login|signin|sign-in|signup|sign-up|register|reset|forgot|oauth2?"
                        r"|sso|logout|auth)(?![a-z])", re.I)),
    ("upload", re.compile(r"upload", re.I)),
]
# Most valuable lead first; the report lists endpoints in this order.
TAG_ORDER = ["rce", "sensitive-file", "redirect/ssrf", "lfi", "sqli", "idor", "upload", "admin", "api", "auth"]


def classify_url(url: str) -> tuple[str, list[str]] | None:
    """Return (shape, tags) for a URL, or None for static files and junk.

    The shape is the URL with parameter values removed, so `?id=1` and `?id=2`
    count as one endpoint instead of flooding the results."""
    try:
        parts = urlsplit(url)
        _ = parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    path = parts.path or "/"
    if path.rsplit(".", 1)[-1].lower() in STATIC_EXT:
        return None
    params = sorted({k.lower() for k, _ in parse_qsl(parts.query, keep_blank_values=True)})
    shape = f"{parts.scheme}://{parts.netloc.lower()}{path}"
    if params:
        shape += "?" + "&".join(f"{p}=" for p in params)
    tags = [tag for tag, names in PARAM_TAGS.items() if names.intersection(params)]
    tags += [tag for tag, pattern in PATH_TAGS if pattern.search(path)]
    return shape, tags


def urls_stage(ctx: Ctx) -> None:
    work = ctx.outdir / "urls"
    work.mkdir(exist_ok=True)
    opts = ctx.opts
    sources: list[tuple[str, Path]] = []
    results = {}
    if ctx.domains:
        # gau reads the Wayback Machine, Common Crawl, OTX and urlscan.
        binary = ctx.tool("gau")
        if binary:
            out = work / "gau.txt"
            results["gau"] = ctx.run([binary, "--subs", "--threads", "3", "--blacklist", ",".join(STATIC_EXT),
                                      "--o", str(out)], stdin_file=write_lines(work / "domains.txt", ctx.domains),
                                     timeout=opts.archive_timeout * 60)
            sources.append(("gau", out))
    elif "gau" in ctx.enabled:
        ctx.record("gau", "skipped", "no domain targets")

    if ctx.live:
        binary = ctx.tool("katana")
        if binary:
            out = work / "katana.txt"
            # -fs fqdn keeps the crawler on the exact hosts it was given.
            results["katana"] = ctx.run(
                [binary, "-list", str(ctx.outdir / "live_urls.txt"), "-jc", "-d", str(opts.crawl_depth),
                 "-fs", "fqdn", "-silent", "-o", str(out), "-rl", str(opts.rate_limit), "-c", "5",
                 "-ct", "10m", "-ef", ",".join(STATIC_EXT), *ctx.headers("-H")], timeout=3600)
            sources.append(("katana", out))
    elif "katana" in ctx.enabled:
        ctx.record("katana", "skipped", "no live web services")

    all_urls: dict[str, None] = {}
    for name, path in sources:
        kept = 0
        for url in iter_lines(path):
            if not ctx.scope.allows(url):
                continue
            classified = classify_url(url)
            if not classified:
                continue
            shape, tags = classified
            kept += 1
            all_urls.setdefault(url)
            if name == "katana" and urlsplit(url).path.lower().endswith((".js", ".mjs")):
                ctx.js_urls.append(url)
            if tags:
                entry = ctx.urls.setdefault(shape, {"example": url, "tags": tags, "sources": []})
                if name not in entry["sources"]:
                    entry["sources"].append(name)
        res = results[name]
        ctx.record(name, res.status, f"{kept} in-scope URLs", res.seconds)
    ctx.url_total = len(all_urls)
    write_lines(ctx.outdir / "urls_all.txt", all_urls)
    ctx.db.upsert(ctx.run_id, "url", ctx.urls)


# ------------------------------------------------- endpoint liveness ----

DEAD = (404, 410)


def _live_netlocs(ctx: Ctx) -> set[str]:
    return {urlsplit(h["url"]).netloc.lower() for h in ctx.live}


def urlcheck_stage(ctx: Ctx) -> None:
    """Ask each interesting endpoint whether it still exists. Archives go back
    years, so most of what they list is gone; the status tells a tester which
    leads are worth opening.

    The request is the endpoint's shape: parameter names with empty values. An
    archived URL can carry someone's old token or trigger an action, so it is
    never replayed as it was. Only hosts that answered in this run are asked."""
    tag_rank = {t: i for i, t in enumerate(TAG_ORDER)}
    known = ctx.db.data("url_checked")
    for shape, u in ctx.urls.items():          # last known status for what this run does not reach
        if shape in known and known[shape].get("status") is not None:
            u["status"] = known[shape]["status"]
    live = _live_netlocs(ctx)
    shapes = [s for s in ctx.urls if urlsplit(s).netloc in live]
    if not shapes:
        if "urlcheck" in ctx.enabled:
            ctx.record("urlcheck", "skipped", "no interesting endpoints on live hosts")
        return
    binary = ctx.tool("urlcheck", "httpx")
    if not binary:
        return
    # Capped: endpoints never checked first, best lead first, then the ones
    # checked longest ago.
    checked = ctx.db.last_runs("url_checked", ctx.run_id)
    shapes.sort(key=lambda s: (checked.get(s, 0), min(tag_rank.get(t, 99) for t in ctx.urls[s]["tags"]), s))
    over = max(0, len(shapes) - ctx.opts.url_probe_max)
    shapes = shapes[: ctx.opts.url_probe_max]
    # One made-up path per host shows whether it answers 200 to anything, in
    # which case a 200 from that host proves nothing.
    token = ctx.keep("canary", secrets.token_hex(8))
    canaries = {f"{urlsplit(s).scheme}://{urlsplit(s).netloc}/{token}": urlsplit(s).netloc for s in shapes}
    out = ctx.outdir / "urlcheck.jsonl"
    res = ctx.run([binary, "-l", str(write_lines(ctx.outdir / "urlcheck.txt", [*canaries, *shapes])),
                   "-json", "-o", str(out), "-silent", "-status-code", "-content-length",
                   "-rate-limit", str(ctx.opts.rate_limit), "-threads", str(ctx.opts.threads),
                   "-timeout", "10", "-retries", "1", *ctx.headers("-H")], timeout=3600)
    status: dict[str, int] = {}
    for rec in read_jsonl(out):
        if isinstance(rec.get("status_code"), int):
            status[str(rec.get("input") or rec.get("url") or "")] = rec["status_code"]
    catchall = {host for url, host in canaries.items() if 200 <= status.get(url, 0) < 300}
    done: dict[str, dict] = {}
    for s in shapes:
        u = ctx.urls[s]
        if s in status:
            u["status"] = status[s]
            if urlsplit(s).netloc in catchall:
                u["catchall"] = True
            done[s] = {"status": status[s]}
        elif res.status == "ok":
            u.pop("status", None)
            done[s] = {"status": None}
    ctx.db.upsert(ctx.run_id, "url_checked", done)
    alive = sum(1 for s in shapes if ctx.urls[s].get("status") not in (None, *DEAD))
    detail = f"{alive} of {len(shapes)} endpoints still answer"
    if catchall:
        detail += f", {len(catchall)} hosts answer 200 to any path"
    if over:
        detail += f", {over} over --url-probe-max left for the next run"
    ctx.record("urlcheck", res.status, detail, res.seconds)


# ---------------------------------------------------------------- arjun ----

def arjun_stage(ctx: Ctx) -> None:
    """Look for parameters an endpoint accepts but no URL ever showed. arjun
    sends a few hundred requests per endpoint, so only the best few are tested
    in each run and the choice rotates."""
    if "arjun" not in ctx.enabled:
        ctx.record("arjun", "skipped", "not enabled (use --profile full)")
        return
    tag_rank = {t: i for i, t in enumerate(TAG_ORDER)}
    live = _live_netlocs(ctx)
    ranked: dict[str, tuple] = {}
    seen: dict[str, set[str]] = {}             # endpoint -> parameter names some URL already uses
    for shape, u in ctx.urls.items():
        parts = urlsplit(shape)
        seen.setdefault(f"{parts.scheme}://{parts.netloc}{parts.path}", set()).update(
            k for k, _ in parse_qsl(parts.query, keep_blank_values=True))
        # A file has no parameters to find, and neither has a page that is gone.
        if parts.netloc not in live or "sensitive-file" in u["tags"] or u.get("status") in DEAD:
            continue
        base = f"{parts.scheme}://{parts.netloc}{parts.path}"
        rank = ("status" not in u, min(tag_rank.get(t, 99) for t in u["tags"]))
        ranked[base] = min(rank, ranked.get(base, rank))
    if not ranked:
        ctx.record("arjun", "skipped", "no live endpoints to test")
        return
    binary = ctx.tool("arjun")
    if not binary:
        return
    tested = ctx.db.last_runs("arjun_done", ctx.run_id)
    chosen = sorted(ranked, key=lambda b: (tested.get(b, 0), ranked[b], b))[: ctx.opts.arjun_urls]
    out = ctx.outdir / "arjun.json"
    cmd = [binary, "-i", str(write_lines(ctx.outdir / "arjun_urls.txt", chosen)), "-oJ", str(out), "-m", "GET",
           "-t", "5", "--rate-limit", str(ctx.opts.rate_limit), "-T", "10", "-q", "--disable-redirects"]
    if ctx.opts.header:
        cmd += ["--headers", "\n".join(ctx.opts.header)]
    res = ctx.run(cmd, timeout=1800, quiet=True)
    try:
        results = json.loads(out.read_text(errors="replace"))
    except (OSError, json.JSONDecodeError):
        results = {}
    for url, info in (results.items() if isinstance(results, dict) else []):
        names = sorted({str(n) for n in as_list(info.get("params") if isinstance(info, dict) else None)}
                       - {n for n in as_list(info.get("params") if isinstance(info, dict) else None)
                          if str(n).lower() in seen.get(url, set())})
        if names and ctx.scope.allows(url):
            lowered = {n.lower() for n in names}
            ctx.params[url] = {"params": names, "tags": [t for t, known in PARAM_TAGS.items() if known & lowered]}
    ctx.db.upsert(ctx.run_id, "param", {f"{url}?{n}=": {} for url, p in ctx.params.items() for n in p["params"]})
    if res.status == "ok":
        ctx.db.upsert(ctx.run_id, "arjun_done", {b: {} for b in chosen})
    ctx.record("arjun", res.status, f"{sum(len(p['params']) for p in ctx.params.values())} hidden parameters on "
                                    f"{len(ctx.params)} of {len(chosen)} endpoints tested ({len(ranked)} candidates)",
               res.seconds)


# ----------------------------------------------------------------- ffuf ----

DEFAULT_WORDLISTS = ["/usr/share/seclists/Discovery/Web-Content/common.txt",
                     "/usr/share/wordlists/dirb/common.txt"]


def ffuf_stage(ctx: Ctx) -> None:
    if "ffuf" not in ctx.enabled:
        ctx.record("ffuf", "skipped", "not enabled (use --profile full)")
        return
    if not ctx.live:
        ctx.record("ffuf", "skipped", "no live web services")
        return
    binary = ctx.tool("ffuf")
    if not binary:
        return
    opts = ctx.opts
    wordlist = next((w for w in [opts.wordlist, *DEFAULT_WORDLISTS] if w and Path(w).is_file()), None)
    if not wordlist:
        ctx.record("ffuf", "skipped", "no wordlist found; pass --wordlist FILE")
        return
    # This is the noisiest stage, so it is capped. Services never fuzzed go
    # first, newest first; then the ones fuzzed longest ago, so the cap rotates
    # through everything instead of hitting the same hosts every run. Ties go
    # to the most promising status.
    order = {200: 0, 403: 1, 401: 2}
    fuzzed = ctx.db.last_runs("ffuf_fuzzed", ctx.run_id)
    first_seen = ctx.db.first_runs("http")
    hosts = sorted(ctx.live, key=lambda h: (fuzzed.get(h["url"], 0), -first_seen.get(h["url"], 0),
                                            order.get(h["status"], 3), h["url"]))
    hosts = hosts[: opts.ffuf_hosts]
    fresh = sum(1 for h in hosts if h["url"] not in fuzzed)
    done: dict[str, dict] = {}
    work = ctx.outdir / "ffuf"
    work.mkdir(exist_ok=True)
    t0 = time.monotonic()
    statuses = set()
    for i, h in enumerate(hosts):
        if ctx.stopped:
            break
        out = work / f"{i:03d}.json"
        res = ctx.run([binary, "-u", h["url"].rstrip("/") + "/FUZZ", "-w", wordlist, "-ac",
                       "-rate", str(opts.rate_limit), "-t", "10", "-timeout", "10",
                       "-maxtime", "600", "-noninteractive", "-s", "-of", "json", "-o", str(out),
                       *ctx.headers("-H")], timeout=660)
        statuses.add(res.status)
        if not res.interrupted:
            done[h["url"]] = {}
        try:
            results = json.loads(out.read_text(errors="replace")).get("results", [])
        except (OSError, json.JSONDecodeError, AttributeError):
            continue
        for r in results[:200]:
            if isinstance(r, dict) and r.get("url") and ctx.scope.allows(str(r["url"])):
                ctx.paths[str(r["url"])] = {"status": r.get("status"), "length": r.get("length"),
                                            "words": r.get("words")}
    ctx.db.upsert(ctx.run_id, "path", ctx.paths, track=("status",))
    ctx.db.upsert(ctx.run_id, "ffuf_fuzzed", done)
    detail = f"{len(ctx.paths)} paths on {len(hosts)} of {len(ctx.live)} services ({Path(wordlist).name})"
    if fuzzed and fresh:
        detail += f", {fresh} fuzzed for the first time"
    ctx.record("ffuf", ", ".join(sorted(statuses)) or "skipped", detail, time.monotonic() - t0)


# --------------------------------------------------------------- nuclei ----

def parse_nuclei(path: Path) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for rec in read_jsonl(path):
        info = rec.get("info") if isinstance(rec.get("info"), dict) else {}
        template = str(rec.get("template-id") or rec.get("templateID") or "")
        if not template:
            continue
        matched = str(rec.get("matched-at") or rec.get("matched") or rec.get("host") or "")
        out.setdefault(f"{template} @ {matched}", {
            "template": template, "name": str(info.get("name") or template),
            "severity": str(info.get("severity") or "unknown").lower(), "matched_at": matched,
            "description": str(info.get("description") or "").strip()[:500],
            "tags": as_list(info.get("tags")), "extracted": as_list(rec.get("extracted-results"))[:5],
        })
    return out


def nuclei_stage(ctx: Ctx) -> None:
    if "nuclei" not in ctx.enabled:
        ctx.record("nuclei", "skipped", "not enabled (use --profile full)")
        return
    # Names with a CNAME get the takeover templates whether or not they serve
    # a web page: a dangling record has no live URL to scan.
    cnames = sorted(n for n, h in ctx.hosts.items() if h["cname"] and (not h["ips"] or ctx.probeable(n)))
    if not ctx.live and not cnames:
        ctx.record("nuclei", "skipped", "no live web services")
        return
    binary = ctx.tool("nuclei")
    if not binary:
        return
    opts = ctx.opts
    common = ["-jsonl", "-silent", "-no-color", "-no-interactsh", "-disable-update-check", "-omit-raw",
              "-omit-template", "-rate-limit", str(opts.rate_limit), *ctx.headers("-H")]
    if not opts.no_template_update:
        # A monitor that runs for months must not keep using the templates it
        # started with. This talks to GitHub, not to the target.
        res = ctx.run([binary, "-update-templates", "-silent"], timeout=600)
        # A failed update (offline, rate-limited) is not a failed run.
        ctx.record("nuclei-templates", "ok" if res.status == "ok" else "skipped",
                   "templates are up to date" if res.status == "ok"
                   else f"update {res.status}; scanning with the installed templates", res.seconds)
    if ctx.live and not ctx.stopped:
        # With --nuclei-full-every N, everything is scanned every N days and
        # only services that are new or changed on the runs in between.
        scan = [h["url"] for h in ctx.live]
        last = ctx.db.data("_meta").get("nuclei_full", {})
        now = datetime.now().astimezone()
        kept: dict[str, dict] = {}
        note = ""
        if opts.nuclei_full_every and last.get("at") and last.get("run") != ctx.run_id:
            age = now - datetime.fromisoformat(last["at"])
            # An hour of slack, so a weekly job that starts a little early still counts.
            if age < timedelta(days=opts.nuclei_full_every) - timedelta(hours=1):
                fresh = ({k for k, _ in ctx.db.new(ctx.run_id, "http")}
                         | {k for k, _, _ in ctx.db.changed(ctx.run_id, "http")})
                scan = [u for u in scan if u in fresh]
                # Findings of the last scans stay in the report for services
                # that are still up and were not looked at again this time.
                rescanned = {urlsplit(u).netloc.lower() for u in scan}
                seen_in = ctx.db.last_runs("finding")
                for key, f in ctx.db.data("finding").items():
                    loc = urlsplit(f.get("matched_at", "")).netloc.lower()
                    if seen_in[key] >= last["run"] and loc in _live_netlocs(ctx) - rescanned:
                        kept[key] = f
                left = max(1, (timedelta(days=opts.nuclei_full_every) - age).days)
                note = (f" that are new or changed, {len(kept)} earlier findings kept "
                        f"(full scan in about {left} day{'' if left == 1 else 's'})")
        if scan:
            out = ctx.outdir / "nuclei.jsonl"
            cmd = [binary, "-l", str(write_lines(ctx.outdir / "nuclei_targets.txt", scan)), "-o", str(out), *common,
                   "-severity", opts.nuclei_severity, "-exclude-tags", "dos,intrusive,fuzz"]
            if opts.nuclei_templates:
                cmd += ["-templates", opts.nuclei_templates]
            res = ctx.run(cmd, timeout=opts.nuclei_timeout * 60)
            # Templates can follow redirects; keep only matches on in-scope hosts.
            ctx.findings = {k: f for k, f in parse_nuclei(out).items() if ctx.scope.allows(f["matched_at"])}
            ctx.record("nuclei", res.status, f"{len(ctx.findings)} findings on {len(scan)} services" + note,
                       res.seconds)
            if res.status == "ok" and not note:
                ctx.db.upsert(ctx.run_id, "_meta", {"nuclei_full": {"at": now.isoformat(timespec="seconds"),
                                                                    "run": ctx.run_id}})
        else:
            ctx.record("nuclei", "skipped", "no services" + note)
        ctx.findings = {**kept, **ctx.findings}
    if cnames and not ctx.stopped:
        out = ctx.outdir / "nuclei_takeover.jsonl"
        res = ctx.run([binary, "-l", str(write_lines(ctx.outdir / "takeover_hosts.txt", cnames)), "-o", str(out),
                       *common, "-templates", "dns", "-templates", "http/takeovers", "-tags", "takeover"],
                      timeout=opts.nuclei_timeout * 60)
        found = {k: f for k, f in parse_nuclei(out).items() if ctx.scope.allows(f["matched_at"])}
        ctx.findings.update(found)
        ctx.record("nuclei-takeover", res.status, f"{len(found)} takeover matches on {len(cnames)} names with a CNAME",
                   res.seconds)
    ctx.db.upsert(ctx.run_id, "finding", ctx.findings)
