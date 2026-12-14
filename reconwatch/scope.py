"""Scope: which hosts and IPs the active stages are allowed to touch.

Rules, one per line in a scope file:

    example.com          exact host
    *.example.com        any subdomain (not example.com itself)
    203.0.113.0/24       IP or network
    !admin.example.com   exclusion

An exclusion wins over an include, except that a host listed by its exact
name beats a wildcard exclusion. Programmes often list their in-scope hosts
and then exclude everything else under the domain:

    www.example.com      in scope
    !*.example.com       every other subdomain is out of scope

An exact exclusion (!www.example.com) still wins over everything.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path

from .targets import Target, hostname_of, is_ip


def _network(pattern: str):
    try:
        return ipaddress.ip_network(pattern, strict=False)
    except ValueError:
        return None


class _Rules:
    def __init__(self, patterns: list[str]):
        self.names: list[str] = []
        self.networks = []
        for p in patterns:
            p = p.strip().lower().rstrip(".")
            if not p:
                continue
            net = _network(p)
            if net is not None:
                self.networks.append(net)
            else:
                self.names.append(p)

    def match(self, host: str) -> bool:
        if is_ip(host):
            addr = ipaddress.ip_address(host)
            return any(addr.version == n.version and addr in n for n in self.networks)
        for p in self.names:
            if p.startswith("*."):
                if host.endswith(p[1:]):
                    return True
            elif host == p:
                return True
        return False

    def names_exactly(self, host: str) -> bool:
        return host in self.names

    def __len__(self) -> int:
        return len(self.names) + len(self.networks)

    def describe(self) -> list[str]:
        return self.names + [str(n) for n in self.networks]


class Scope:
    def __init__(self, includes: list[str], excludes: list[str] | None = None):
        self.includes = _Rules(includes)
        self.excludes = _Rules(excludes or [])

    @classmethod
    def for_targets(cls, targets: list[Target], excludes: list[str] | None = None) -> Scope:
        """Default scope: each domain with its subdomains, and each IP given."""
        inc: list[str] = []
        for t in targets:
            inc.append(t.value)
            if t.kind == "domain":
                inc.append("*." + t.value)
        return cls(inc, excludes)

    @classmethod
    def from_file(cls, path: str | Path, extra_excludes: list[str] | None = None) -> Scope:
        includes, excludes = [], list(extra_excludes or [])
        for raw in Path(path).read_text().splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            if line.startswith("!"):
                excludes.append(line[1:].strip())
            else:
                includes.append(line)
        if not includes:
            raise ValueError(f"scope file {path} has no include rules")
        return cls(includes, excludes)

    def allows(self, target: str) -> bool:
        """True if the host of this host/URL/host:port is in scope."""
        host = hostname_of(target)
        if not host or self.excludes.names_exactly(host):
            return False
        if self.includes.names_exactly(host):
            return True
        return not self.excludes.match(host) and self.includes.match(host)

    def covers_part_of(self, domain: str) -> bool:
        """True if some include rule is this domain or lies under it. Such a
        domain is a fair starting point for finding subdomains even when the
        domain itself is not in scope (a programme listing only *.example.com)."""
        domain = domain.lower().rstrip(".")
        return any(name.removeprefix("*.") == domain or name.endswith("." + domain) for name in self.includes.names)

    def describe(self) -> str:
        return ", ".join(self.includes.describe() + ["!" + e for e in self.excludes.describe()])
