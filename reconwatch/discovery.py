"""Discovery stages: whois, subdomain enumeration, permutations, DNS resolution.

Nothing here sends traffic to the target's own servers except DNS lookups.
"""

from __future__ import annotations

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


# -------------------------------------------- permutations (dnsgen+massdns) ----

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


def parse_massdns(path: Path) -> dict[str, set[str]]:
    """massdns simple output: `name. A 1.2.3.4` / `name. CNAME target.`"""
    out: dict[str, set[str]] = {}
    for line in iter_lines(path):
        parts = line.split()
        if len(parts) >= 3 and parts[1] in ("A", "CNAME"):
            out.setdefault(parts[0].rstrip(".").lower(), set()).add(
                parts[2].rstrip(".") if parts[1] == "A" else "cname")
    return out


def permute_stage(ctx: Ctx) -> None:
    if "dnsgen" not in ctx.enabled:
        ctx.record("dnsgen", "skipped", "not enabled (use --profile full)")
        return
    if not ctx.domains:
        ctx.record("dnsgen", "skipped", "no domain targets")
        return
    dnsgen = ctx.tool("dnsgen")
    massdns = ctx.tool("dnsgen", "massdns") if dnsgen else None
    if not (dnsgen and massdns):
        return
    t0 = time.monotonic()
    work = ctx.outdir / "permutations"
    seeds = write_lines(work / "seeds.txt", sorted(ctx.hosts)[: ctx.opts.permute_seeds])
    generated = work / "dnsgen.txt"
    ctx.run([dnsgen, str(seeds)], stdout_file=generated, timeout=600)
    candidates = []
    for name in iter_lines(generated, limit=2_000_000):
        name = name.lower()
        if name not in ctx.hosts and ctx.scope.allows(name):
            candidates.append(name)
            if len(candidates) >= ctx.opts.permute_max:
                break
    if not candidates:
        ctx.record("dnsgen", "ok", "no new candidate names generated", time.monotonic() - t0)
        return
    cand_file = write_lines(work / "candidates.txt", candidates)
    resolved = work / "massdns.txt"
    res = ctx.run([massdns, "-r", str(resolvers_file(ctx)), "-t", "A", "-o", "S", "-q", "-s", "500",
                   "-w", str(resolved), str(cand_file)], timeout=1800)
    wildcard = wildcard_map(ctx)
    added = 0
    for name, answers in parse_massdns(resolved).items():
        ips = answers - {"cname"}
        if ips and ips <= wildcard.get(ctx.root_of(name), set()):
            continue        # only resolves because of a wildcard record
        added += ctx.add_host(name, "dnsgen") and len(ctx.hosts[name]["sources"]) == 1
    ctx.record("dnsgen", res.status, f"{len(candidates)} permutations tried with massdns, {added} new names resolve",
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


def resolve_stage(ctx: Ctx) -> None:
    names = sorted(ctx.hosts)
    t0 = time.monotonic()
    binary = ctx.bins.get("dnsx") if "dnsx" in ctx.enabled else None
    if ctx.stopped:
        ctx.record("dnsx", "skipped", "run was interrupted")
        return
    if names and binary:
        hosts_file = write_lines(ctx.outdir / "hosts_all.txt", names)
        out = ctx.outdir / "dnsx.jsonl"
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
    if ctx.ips and binary and not ctx.stopped:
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
    write_lines(ctx.outdir / "hosts_resolved.txt", resolved)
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
    if ctx.ips:
        detail += f", {len(ctx.ptr)} of {len(ctx.ips)} IPs have reverse DNS"
    ctx.record(tool, status, detail, time.monotonic() - t0)
