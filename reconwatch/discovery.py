"""Discovery stages: whois, subdomain enumeration, permutations, DNS resolution,
TLS certificate names and network ownership.

Only the TLS stage sends traffic to the target's own servers; the rest is DNS
lookups and third-party sources.
"""

from __future__ import annotations

import ipaddress
import json
import re
import secrets
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .context import Ctx, as_list, iter_lines, read_jsonl, write_lines

HOST_IN_TEXT = re.compile(r"(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}", re.I)
EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
RESOLVERS = Path(__file__).with_name("resolvers.txt")



def resolvers_file(ctx: Ctx) -> Path:
    """Resolver list for dnsx and massdns.

    The system resolver is the default: public resolvers silently drop bulk
    queries on many networks, which makes live hosts look dead. --resolvers
    overrides it; the bundled public list is the last resort."""
    if ctx.opts.resolvers:
        return Path(ctx.opts.resolvers)
    found = []
    try:
        for line in Path("/etc/resolv.conf").read_text().splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver" and re.fullmatch(r"[0-9.]+", parts[1]):
                found.append(parts[1])
    except OSError:
        pass
    return write_lines(ctx.outdir / "resolvers.txt", found) if found else RESOLVERS


# ---------------------------------------------------------------- whois ----

WHOIS_FIRST = {
    "registrar": r"^[ \t]*Registrar:[ \t]*(\S.*)$",
    "created": r"^[ \t]*(?:Creation Date|created|RegDate):[ \t]*(\S.*)$",
    "expires": r"^[ \t]*(?:Registry Expiry Date|Registrar Registration Expiration Date|Expiry Date|paid-till):[ \t]*(\S.*)$",
    "org": r"^[ \t]*(?:Registrant Organization|OrgName|org-name|organisation|descr):[ \t]*(\S.*)$",
    "country": r"^[ \t]*(?:Registrant Country|Country):[ \t]*(\S.*)$",
    "netrange": r"^[ \t]*(?:NetRange|inetnum):[ \t]*(\S.*)$",
    "cidr": r"^[ \t]*(?:CIDR|route):[ \t]*(\S.*)$",
    "netname": r"^[ \t]*NetName:[ \t]*(\S.*)$",
    "asn": r"^[ \t]*(?:OriginAS|origin):[ \t]*(\S.*)$",
}


def parse_whois(text: str) -> dict:
    out: dict = {}
    for name, pattern in WHOIS_FIRST.items():
        m = re.search(pattern, text, re.I | re.M)
        if m and m.group(1).strip():
            out[name] = m.group(1).strip()
    ns = sorted({m.strip().lower() for m in re.findall(r"^[ \t]*Name Server:[ \t]*(\S+)", text, re.I | re.M)})
    if ns:
        out["nameservers"] = ns
    emails = sorted({e.lower() for e in EMAIL.findall(text)})
    if emails:
        out["emails"] = emails[:6]
    return out


def whois_stage(ctx: Ctx) -> None:
    binary = ctx.tool("whois")
    if not binary:
        return
    # Whois servers rate-limit hard; a few IPs are enough to learn who owns a range.
    subjects = ctx.domains + ctx.ips[:5]
    t0 = time.monotonic()
    for subject in subjects:
        if ctx.stopped:
            break
        raw = ctx.outdir / "whois" / f"{subject.replace(':', '_')}.txt"
        raw.parent.mkdir(exist_ok=True)
        ctx.run([binary, "--", subject], stdout_file=raw, timeout=45)
        info = parse_whois(raw.read_text(errors="replace")) if raw.exists() else {}
        if info:
            ctx.whois[subject] = info
    ctx.db.upsert(ctx.run_id, "whois", ctx.whois)
    ctx.record("whois", "ok", f"{len(ctx.whois)} of {len(subjects)} lookups returned data",
               time.monotonic() - t0)


# ------------------------------------------------- subdomain enumeration ----

def fetch_crtsh(domain: str, timeout: int = 60) -> set[str]:
    """Certificate Transparency names for a domain from crt.sh."""
    url = "https://crt.sh/?" + urllib.parse.urlencode({"q": f"%.{domain}", "output": "json"})
    req = urllib.request.Request(url, headers={"User-Agent": "reconwatch"})
    last: Exception | None = None
    for _ in range(3):          # crt.sh is often overloaded; retry a little
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                rows = json.load(resp)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            last = exc
            time.sleep(3)
            continue
        names: set[str] = set()
        for row in rows if isinstance(rows, list) else []:
            for field in ("name_value", "common_name"):
                names.update(str(row.get(field) or "").split())
        return names
    raise RuntimeError(f"crt.sh unavailable: {last}")


def _names_in_file(path: Path) -> set[str]:
    """Every hostname mentioned in a tool's output, whatever its line format."""
    found: set[str] = set()
    for line in iter_lines(path):
        found.update(m.lower() for m in HOST_IN_TEXT.findall(line))
    return found


def subdomain_stage(ctx: Ctx) -> None:
    for d in ctx.domains:
        ctx.add_host(d, "input")
    if not ctx.domains:
        for name in ("subfinder", "assetfinder", "amass", "crtsh"):
            if name in ctx.enabled:
                ctx.record(name, "skipped", "no domain targets")
        return
    subs = ctx.outdir / "subdomains"
    subs.mkdir(exist_ok=True)
    opts = ctx.opts

    def tool_job(name: str, cmd_for, timeout: float, stdout: bool):
        binary = ctx.tool(name)
        if not binary:
            return None

        def job():
            t0, names, statuses = time.monotonic(), set(), set()
            for d in ctx.domains:
                out = subs / f"{name}_{d}.txt"
                res = ctx.run(cmd_for(binary, d, out), stdout_file=out if stdout else None, timeout=timeout)
                statuses.add(res.status)
                names |= _names_in_file(out)
            return name, names, ", ".join(sorted(statuses)), time.monotonic() - t0
        return job

    def amass_job(binary: str):
        # amass v5 stores what it finds in its own database: `enum` collects,
        # `subs -names` prints. Hostnames are pulled out of whatever it prints,
        # so the relationship lines of older versions work too.
        def job():
            t0, names, statuses = time.monotonic(), set(), set()
            for d in ctx.domains:
                out = subs / f"amass_{d}.txt"
                res = ctx.run([binary, "enum", "-silent", "-d", d, "-timeout", str(opts.amass_timeout)],
                              stdout_file=out, timeout=(opts.amass_timeout + 2) * 60, quiet=True)
                statuses.add(res.status)
                names |= _names_in_file(out)
                listed = subs / f"amass_subs_{d}.txt"
                ctx.run([binary, "subs", "-names", "-d", d], stdout_file=listed, timeout=120, quiet=True)
                names |= _names_in_file(listed)
            return "amass", names, ", ".join(sorted(statuses)), time.monotonic() - t0
        return job

    def crtsh_job():
        t0, names, errors = time.monotonic(), set(), []
        for d in ctx.domains:
            try:
                got = fetch_crtsh(d)
            except RuntimeError as exc:
                errors.append(str(exc))
                continue
            write_lines(subs / f"crtsh_{d}.txt", sorted(got))
            names |= got
        return "crtsh", names, "unavailable (crt.sh did not answer)" if errors else "ok", time.monotonic() - t0

    jobs = [
        tool_job("subfinder", lambda b, d, o: [b, "-d", d, "-silent", "-o", str(o)]
                 + (["-all"] if opts.all_sources else []), 900, False),
        tool_job("assetfinder", lambda b, d, o: [b, "-subs-only", d], 300, True),
    ]
    if "amass" not in ctx.enabled:
        ctx.record("amass", "skipped", "not enabled (use --profile full)")
    else:
        amass = ctx.tool("amass")
        if amass:
            jobs.append(amass_job(amass))
    if "crtsh" in ctx.enabled and not ctx.stopped:
        jobs.append(crtsh_job)
    elif "crtsh" not in ctx.enabled:
        ctx.record("crtsh", "skipped", "not enabled (profile or --skip)")
    jobs = [j for j in jobs if j]
    if not jobs:
        return
    with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        for name, names, status, seconds in pool.map(lambda j: j(), jobs):
            before = len(ctx.hosts)
            kept = sum(ctx.add_host(n, name) for n in names)
            ctx.record(name, status, f"{kept} in-scope names, {len(ctx.hosts) - before} not seen by earlier sources",
                       seconds)


# ------------------------------------------- permutations (alterx+puredns) ----

def _wildcard_ips(domain: str) -> set[str]:
    """IPs a wildcard DNS record returns for names that cannot exist."""
    ips: set[str] = set()
    for _ in range(2):
        try:
            infos = socket.getaddrinfo(f"{secrets.token_hex(8)}.{domain}", None, socket.AF_INET)
        except OSError:
            continue
        ips.update(i[4][0] for i in infos)
    return ips


def wildcard_map(ctx: Ctx) -> dict[str, set]:
    for d in ctx.domains:
        if d not in ctx.wildcards:
            ctx.wildcards[d] = _wildcard_ips(d)
    return ctx.wildcards


def permute_stage(ctx: Ctx) -> None:
    """Guess names from the known ones (`api` -> `api-dev`, `staging-api`) with
    alterx and keep the ones that resolve. puredns does the resolving: it
    detects wildcard zones at any depth, which a check on the root alone misses."""
    if "alterx" not in ctx.enabled:
        ctx.record("alterx", "skipped", "not enabled (use --profile full)")
        return
    if not ctx.domains:
        ctx.record("alterx", "skipped", "no domain targets")
        return
    alterx = ctx.tool("alterx")
    puredns = ctx.tool("alterx", "puredns") if alterx else None
    massdns = ctx.tool("alterx", "massdns") if puredns else None
    if not (alterx and puredns and massdns):
        return
    t0 = time.monotonic()
    work = ctx.outdir / "permutations"
    seeds = write_lines(work / "seeds.txt", sorted(ctx.hosts)[: ctx.opts.permute_seeds])
    generated = work / "alterx.txt"
    ctx.run([alterx, "-l", str(seeds), "-enrich", "-silent", "-disable-update-check",
             "-limit", str(ctx.opts.permute_max * 2), "-o", str(generated)], timeout=600)
    candidates = []
    for name in iter_lines(generated, limit=2_000_000):
        name = name.lower()
        if name not in ctx.hosts and ctx.scope.allows(name):
            candidates.append(name)
            if len(candidates) >= ctx.opts.permute_max:
                break
    if not candidates:
        ctx.record("alterx", "ok", "no new candidate names generated", time.monotonic() - t0)
        return
    cand_file = write_lines(work / "candidates.txt", candidates)
    resolved = work / "puredns.txt"
    resolvers = str(resolvers_file(ctx))
    res = ctx.run([puredns, "resolve", str(cand_file), "--bin", massdns, "--resolvers", resolvers,
                   "--resolvers-trusted", resolvers, "--rate-limit", "500", "--rate-limit-trusted", "200",
                   "--write", str(resolved), "--quiet"], timeout=1800, quiet=True)
    wanted = set(candidates)
    added = sum(ctx.add_host(name.lower(), "alterx") for name in iter_lines(resolved) if name.lower() in wanted)
    ctx.record("alterx", res.status, f"{len(candidates)} permutations tried with puredns, {added} new names resolve",
               time.monotonic() - t0)


# ------------------------------------------------------------ resolution ----

def _resolve_with_socket(names: list[str]) -> dict[str, list[str]]:
    def lookup(name):
        try:
            return name, sorted({i[4][0] for i in socket.getaddrinfo(name, None, socket.AF_INET)})
        except OSError:
            return name, []
    with ThreadPoolExecutor(max_workers=20) as pool:
        return dict(pool.map(lookup, names))


def resolve_stage(ctx: Ctx, only: list[str] | None = None) -> None:
    """Resolve every known name, or just `only` when a later stage (TLS
    certificates) has added a few more."""
    names = sorted(ctx.hosts) if only is None else sorted(only)
    extra = "" if only is None else "_extra"
    t0 = time.monotonic()
    binary = ctx.bins.get("dnsx") if "dnsx" in ctx.enabled else None
    if ctx.stopped:
        ctx.record("dnsx", "skipped", "run was interrupted")
        return
    if names and binary:
        write_lines(ctx.outdir / "hosts_all.txt", sorted(ctx.hosts))
        hosts_file = write_lines(ctx.outdir / f"hosts_input{extra}.txt", names)
        out = ctx.outdir / f"dnsx{extra}.jsonl"
        res = ctx.run([binary, "-l", str(hosts_file), "-a", "-cname", "-resp", "-cdn", "-json",
                       "-silent", "-t", "20", "-retry", "3", "-r", str(resolvers_file(ctx)),
                       "-o", str(out)], timeout=3600)
        for rec in read_jsonl(out):
            h = ctx.hosts.get(str(rec.get("host", "")).lower().rstrip("."))
            if h is not None:
                h["ips"] = sorted(set(as_list(rec.get("a"))))
                h["cname"] = [c.rstrip(".").lower() for c in as_list(rec.get("cname"))]
                h["cdn"] = str(rec.get("cdn-name") or "")
        # Second opinion for names that got no answer at all, so a dropped
        # query cannot hide a live host.
        silent = [n for n in names if not ctx.hosts[n]["ips"] and not ctx.hosts[n]["cname"]]
        if len(silent) <= 5000 and not ctx.stopped:
            for name, ips in _resolve_with_socket(silent).items():
                ctx.hosts[name]["ips"] = ips
        status, tool = res.status, "dnsx"
    elif names:
        # dnsx missing or skipped: later stages still need addresses.
        for name, ips in _resolve_with_socket(names).items():
            ctx.hosts[name]["ips"] = ips
        status, tool = "ok", "dnsx (fallback: system resolver)"
    else:
        status, tool = ("ok" if ctx.ips and binary else "skipped"), "dnsx"
    if ctx.ips and binary and not ctx.stopped and only is None:
        ips_file = write_lines(ctx.outdir / "ips_input.txt", ctx.ips)
        out = ctx.outdir / "dnsx_ptr.jsonl"
        ctx.run([binary, "-l", str(ips_file), "-ptr", "-resp", "-json", "-silent", "-o", str(out)], timeout=600)
        for rec in read_jsonl(out):
            ptr = [p.rstrip(".").lower() for p in as_list(rec.get("ptr"))]
            if ptr:
                ctx.ptr[str(rec.get("host", ""))] = ptr
    # Wildcard DNS (*.example.com) makes every invented name resolve. Flag names
    # whose addresses are exactly the wildcard's; see Ctx.probeable.
    flagged = 0
    if names and not ctx.stopped:
        wildcard = wildcard_map(ctx)
        for n in names:
            h, root = ctx.hosts[n], ctx.root_of(n)
            if n != root and h["ips"] and set(h["ips"]) <= wildcard.get(root, set()):
                h["wildcard"] = True
                flagged += 1
    resolved = [n for n in names if ctx.hosts[n]["ips"]]
    write_lines(ctx.outdir / "hosts_resolved.txt", [n for n in sorted(ctx.hosts) if ctx.hosts[n]["ips"]])
    # `resolves` and `cname_to` are what the diff watches: a known name that
    # starts or stops resolving, or whose CNAME now points somewhere else.
    # After a cut-short lookup a name without an answer says nothing, so its
    # stored state is left alone.
    complete = status == "ok" and not ctx.stopped
    ctx.db.upsert(ctx.run_id, "host", {
        n: {"sources": sorted(h["sources"]), "ips": h["ips"], "cname": h["cname"], "cdn": h["cdn"],
            "wildcard": h["wildcard"], "resolves": bool(h["ips"]), "cname_to": (h["cname"] or [""])[0]}
        for n, h in ctx.hosts.items() if complete or h["ips"] or h["cname"]}, track=("resolves", "cname_to"))
    detail = f"{len(resolved)} of {len(names)} names resolve"
    if flagged:
        skipped = sum(1 for n in resolved if not ctx.probeable(n))
        detail += f", {flagged} match wildcard DNS ({skipped} of them single-source, not probed)"
    if ctx.ips and only is None:
        detail += f", {len(ctx.ptr)} of {len(ctx.ips)} IPs have reverse DNS"
    ctx.record(tool if only is None else "dnsx (names from certificates)", status, detail, time.monotonic() - t0)


# ------------------------------------------------- TLS certificate names ----

def tls_stage(ctx: Ctx) -> None:
    """Read the certificate each host serves on 443. Its subject alternative
    names often list sibling hosts no passive source knows; in-scope ones join
    the host list and are resolved before the port scan."""
    targets = [n for n in sorted(ctx.hosts) if ctx.probeable(n)] + ctx.ips + ctx.extra_probe
    if not targets:
        if "tlsx" in ctx.enabled:
            ctx.record("tlsx", "skipped", "nothing resolved to connect to")
        return
    binary = ctx.tool("tlsx")
    if not binary:
        return
    out = ctx.outdir / "tlsx.jsonl"
    res = ctx.run([binary, "-l", str(write_lines(ctx.outdir / "tlsx_targets.txt", targets)), "-san", "-cn",
                   "-json", "-silent", "-c", str(ctx.opts.threads), "-timeout", "8", "-o", str(out)],
                  timeout=1800, quiet=True)
    before, certs, added = set(ctx.hosts), 0, []
    for rec in read_jsonl(out):
        certs += 1
        for name in as_list(rec.get("subject_an")) + as_list(rec.get("subject_cn")):
            name = str(name).strip().lower().rstrip(".")
            # A wildcard entry names no host in particular.
            if not name.startswith("*.") and ctx.add_host(name, "tlsx") and name not in before and name not in added:
                added.append(name)
    ctx.record("tlsx", res.status, f"{certs} certificates read from {len(targets)} hosts, {len(added)} new in-scope names",
               res.seconds)
    if added and not ctx.stopped:
        resolve_stage(ctx, only=added)


# ------------------------------------------------------ network ownership ----

def _whois_query(server: str, text: str, timeout: int = 20) -> str:
    with socket.create_connection((server, 43), timeout=timeout) as sock:
        sock.sendall(text.encode())
        chunks = []
        while len(chunks) < 4096:
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
    return b"".join(chunks).decode(errors="replace")


def _public(ip: str) -> bool:
    return ":" not in ip and ipaddress.ip_address(ip).is_global


def network_stage(ctx: Ctx) -> None:
    """Which autonomous systems the target's own addresses sit in, and what
    else those announce. A company-owned AS points at address space worth
    asking the programme about. These are leads: nothing here is added to the
    scope or scanned."""
    if "whois" not in ctx.enabled or ctx.stopped:
        return
    ips: dict[str, None] = dict.fromkeys(ctx.ips)
    for h in ctx.hosts.values():
        if not h["cdn"]:
            ips.update(dict.fromkeys(h["ips"]))
    # Private and loopback addresses belong to no public network.
    sample = [ip for ip in ips if _public(ip)][:200]
    if not sample:
        return
    t0 = time.monotonic()
    try:
        # Team Cymru's bulk interface: one connection for all addresses.
        text = _whois_query("whois.cymru.com", "begin\nverbose\n" + "\n".join(sample) + "\nend\n")
    except OSError as exc:
        ctx.record("networks", "skipped", f"ASN lookup unavailable: {exc}")
        return
    found: dict[str, dict] = {}
    for line in text.splitlines():
        cols = [c.strip() for c in line.split("|")]
        if len(cols) >= 7 and cols[0].isdigit():
            net = found.setdefault("AS" + cols[0], {"asn": "AS" + cols[0], "name": cols[6], "ips": [],
                                                    "prefixes": [], "prefix_count": 0})
            net["ips"].append(cols[1])
    # What each AS announces, from the RADB routing registry. A hosting
    # provider announces thousands of prefixes that say nothing about the
    # target, so only small networks are listed.
    for net in sorted(found.values(), key=lambda n: -len(n["ips"]))[:8]:
        if ctx.stopped:
            break
        try:
            routes = re.findall(r"^route:\s+(\S+)", _whois_query("whois.radb.net", f"-i origin {net['asn']}\n"), re.M)
        except OSError:
            continue
        routes = sorted(set(routes))
        net["prefix_count"] = len(routes)
        net["prefixes"] = routes if len(routes) <= 40 else []
    ctx.networks = sorted(found.values(), key=lambda n: (-len(n["ips"]), n["asn"]))
    ctx.db.upsert(ctx.run_id, "network", {f"{n['asn']} {n['name']}": {} for n in ctx.networks})
    if not ctx.db.mark_done(ctx.run_id, "networks"):
        ctx.baseline.add("network")
    ctx.record("networks", "ok", f"{len(sample)} addresses sit in {len(ctx.networks)} autonomous systems",
               time.monotonic() - t0)
