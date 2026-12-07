"""Turn a programme's published scope into a reconwatch scope file.

The data comes from the public bounty-targets-data mirror of HackerOne and
Bugcrowd, which is refreshed hourly and needs no account. The whole list is
downloaded and searched locally, so the programme you are looking at is never
sent anywhere.

The result is a draft. Programmes describe scope in free text that no parser
gets fully right, so every entry that could not be turned into a rule is kept
as a comment and the file must be read before it is used.
"""

from __future__ import annotations

import difflib
import ipaddress
import json
import re
import urllib.request
from pathlib import Path

from .targets import is_hostname, is_ip

SOURCE = "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/{}_data.json"
PLATFORMS = ("hackerone", "bugcrowd")
# Asset types that name something reachable over the network.
NETWORK_TYPES = {"url", "wildcard", "cidr", "ip_address", "domain", "website", "api", "network", "other"}


def fetch_programs(platform: str, timeout: int = 120) -> list[dict]:
    req = urllib.request.Request(SOURCE.format(platform), headers={"User-Agent": "reconwatch"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8", "replace"))
    return data if isinstance(data, list) else []


def handle_of(platform: str, program: dict) -> str:
    if platform == "hackerone":
        return str(program.get("handle") or "").lower()
    return str(program.get("url") or "").rstrip("/").rsplit("/", 1)[-1].lower()


def rule_for(text: str) -> tuple[str | None, bool]:
    """(rule, narrowed) for one scope entry, or (None, False) if it is not a
    plain host, wildcard, address or network. `narrowed` is True when a path
    was dropped: the entry named part of a host and the rule covers all of it."""
    value = text.strip().lower()
    value = re.sub(r"^[a-z][a-z0-9+.-]*://", "", value)
    host, _, path = value.partition("/")
    if path and is_ip(host):                      # 203.0.113.0/24 is a network, not a host with a path
        try:
            return str(ipaddress.ip_network(value, strict=False)), False
        except ValueError:
            pass
    host = host.split("@")[-1]
    if not is_ip(host):
        host = re.sub(r":\d+$", "", host)
    host = host.rstrip(".")
    narrowed = bool(path.strip("/*"))
    if is_ip(host) or is_hostname(host):
        return host, narrowed
    if host.startswith("*.") and is_hostname(host[2:]):
        return host, narrowed
    return None, False


def _assets(platform: str, program: dict, key: str) -> list[tuple[str, str, bool]]:
    """(text, type, bounty) for each entry in in_scope / out_of_scope."""
    out = []
    for item in (program.get("targets") or {}).get(key) or []:
        if not isinstance(item, dict):
            continue
        if platform == "hackerone":
            text, kind = str(item.get("asset_identifier") or ""), str(item.get("asset_type") or "")
            bounty = item.get("eligible_for_bounty") is not False
        else:
            text = str(item.get("uri") or item.get("target") or item.get("name") or "")
            kind, bounty = str(item.get("type") or ""), True
        if text.strip():
            out.append((text.strip(), kind.lower(), bounty))
    return out


def build(platform: str, program: dict) -> tuple[list[str], dict]:
    """Scope file lines for a programme, and counts of what happened."""
    name = str(program.get("name") or handle_of(platform, program))
    lines = [f"# Scope for {name} ({platform}), imported from the public bounty-targets-data list.",
             f"# Programme page: {program.get('url') or 'unknown'}",
             "# This is a draft: read the programme's own page and correct this file before using it.",
             "# Entries that could not be turned into a rule are kept below as comments.", ""]
    stats = {"rules": 0, "excluded": 0, "unsupported": 0, "roots": []}
    seen: set[str] = set()
    unsupported: list[str] = []
    for key, prefix in (("in_scope", ""), ("out_of_scope", "!")):
        lines.append("# In scope" if not prefix else "# Out of scope")
        for text, kind, bounty in _assets(platform, program, key):
            if kind not in NETWORK_TYPES:
                unsupported.append(f"#   [{kind or 'unknown'}] {text}")
                continue
            # One entry can list several hosts. Anything else in it makes it
            # prose ("everything except x.example.com"): a host named in a
            # sentence is never taken as in scope, though it is still excluded
            # when the sentence is in the out-of-scope list.
            parts = [(p, *rule_for(p)) for p in re.split(r"[,\s]+", text) if p]
            prose = any(rule is None for _, rule, _ in parts)
            if prose:
                unsupported.append(f"#   [{kind}] {text}")
                if not prefix:
                    continue
            for part, rule, narrowed in parts:
                if rule is None:
                    continue
                if narrowed and not prefix:
                    # Part of a host is in scope: the rule would allow all of it.
                    unsupported.append(f"#   [{kind}] {part}   (only this path is in scope; add the host by hand "
                                       "if that is acceptable)")
                    continue
                if prefix + rule in seen:
                    continue
                seen.add(prefix + rule)
                note = "   # whole host excluded: only a path was out of scope" if narrowed else ""
                note = note or ("   # named in a sentence, see the comments below" if prose else "")
                note = note or ("" if bounty or prefix else "   # in scope, no bounty")
                lines.append(prefix + rule + note)
                stats["excluded" if prefix else "rules"] += 1
                if not prefix and rule.startswith("*.") and rule[2:] not in stats["roots"]:
                    stats["roots"].append(rule[2:])
        lines.append("")
    if unsupported:
        lines += ["# Not imported (apps, source code, free text, unusual patterns):", *unsupported, ""]
    stats["unsupported"] = len(unsupported)
    return lines, stats


def run(spec: str, say=print) -> int:
    """`--import-scope PLATFORM:HANDLE`: write scope-HANDLE.txt in the current directory."""
    platform, _, handle = spec.partition(":")
    platform, handle = platform.strip().lower(), handle.strip().lower().rstrip("/").rsplit("/", 1)[-1]
    if platform not in PLATFORMS or not re.fullmatch(r"[a-z0-9_.-]+", handle):
        say(f"error: --import-scope expects PLATFORM:HANDLE, with PLATFORM one of {', '.join(PLATFORMS)}; "
            "the handle is the last part of the programme's URL")
        return 2
    say(f"Downloading the public {platform} programme list...")
    try:
        programs = fetch_programs(platform)
    except (OSError, ValueError) as exc:
        say(f"error: cannot download the programme list: {exc}")
        return 1
    by_handle = {handle_of(platform, p): p for p in programs if isinstance(p, dict)}
    program = by_handle.get(handle)
    if program is None:
        close = difflib.get_close_matches(handle, by_handle, n=5, cutoff=0.6)
        say(f"error: no public {platform} programme with the handle '{handle}'."
            + (f" Did you mean: {', '.join(close)}?" if close else "")
            + " Private programmes are not in the public list; write their scope file by hand.")
        return 1
    lines, stats = build(platform, program)
    if not stats["rules"]:
        say("error: nothing in that programme's scope could be turned into a rule "
            f"({stats['unsupported']} entries are apps, source code or free text).")
        return 1
    path = Path(f"scope-{handle}.txt")
    text = "\n".join(lines).rstrip("\n") + "\n"
    if path.exists():
        # An existing file may have been corrected by hand: show what the
        # programme changed and leave the choice to the user.
        old = {ln.split("#", 1)[0].strip() for ln in path.read_text().splitlines()} - {""}
        new = {ln.split("#", 1)[0].strip() for ln in lines} - {""}
        if old == new:
            say(f"{path} already matches the published scope ({stats['rules']} rules).")
            return 0
        for rule in sorted(new - old):
            say(f"  + {rule}")
        for rule in sorted(old - new):
            say(f"  - {rule}")
        path = path.with_suffix(".txt.new")
        say(f"{path.name[:-4]} exists and differs from the published scope as shown; it was left alone.")
    path.write_text(text)
    say(f"Wrote {path}: {stats['rules']} in-scope rules, {stats['excluded']} exclusions, "
        f"{stats['unsupported']} entries not imported (listed as comments).")
    say("Read it against the programme page before use. Then, for example:")
    roots = " ".join(stats["roots"][:3]) or "TARGET"
    say(f"  python3 -m reconwatch {roots} --scope {path}")
    return 0
