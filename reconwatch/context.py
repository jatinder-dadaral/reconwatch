"""Shared state passed from stage to stage during one run."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from . import runner
from .db import DB
from .scope import Scope

# Stages grouped by how much they touch the target.
PASSIVE = ["whois", "subfinder", "assetfinder", "crtsh", "dnsx", "gau"]
ACTIVE = ["tlsx", "naabu", "nmap", "httpx", "screenshots", "whatweb", "katana", "js", "urlcheck"]
# amass sends nothing to the target but is slow for the few names it adds, so
# it only runs in the full profile. alterx also needs puredns and massdns.
HEAVY = ["amass", "alterx", "ffuf", "arjun", "nuclei"]
ALL_STAGES = PASSIVE + ACTIVE + HEAVY
NO_TARGET_TRAFFIC = set(PASSIVE) | {"amass"}   # running only these needs no authorisation prompt
PROFILES = {
    "passive": PASSIVE,
    "default": PASSIVE + ACTIVE,
    "full": PASSIVE + ACTIVE + HEAVY,
}
# "screenshots", "js" and "urlcheck" are done with httpx, "crtsh" is built in.
EXTERNAL_TOOLS = [t for t in ALL_STAGES if t not in ("crtsh", "screenshots", "js", "urlcheck")] + ["puredns", "massdns"]


@dataclass
class Ctx:
    opts: object
    domains: list[str]
    ips: list[str]
    scope: Scope
    outdir: Path
    db: DB
    run_id: int
    enabled: set[str]
    bins: dict[str, str | None]
    log: Path = field(init=False)
    stage_log: list[dict] = field(default_factory=list)
    extra_probe: list[str] = field(default_factory=list)     # host:port given explicitly as a target
    # results, filled in as stages run
    whois: dict[str, dict] = field(default_factory=dict)
    hosts: dict[str, dict] = field(default_factory=dict)     # name -> sources, ips, cname, cdn
    ptr: dict[str, list[str]] = field(default_factory=dict)  # ip -> reverse DNS names
    dropped: int = 0                                         # out-of-scope names discarded
    ports: dict[str, dict] = field(default_factory=dict)     # "ip:port/proto" -> service info
    live: list[dict] = field(default_factory=list)           # httpx results
    urls: dict[str, dict] = field(default_factory=dict)      # url shape -> example, tags, sources
    url_total: int = 0
    paths: dict[str, dict] = field(default_factory=dict)     # ffuf hits
    screenshots: dict[str, str] = field(default_factory=dict)
    findings: dict[str, dict] = field(default_factory=dict)  # nuclei results
    wildcards: dict[str, set] = field(default_factory=dict)  # root domain -> wildcard IPs
    gone: dict[str, list[str]] = field(default_factory=dict)  # kind -> assets that were there and are not now
    js_urls: list[str] = field(default_factory=list)         # JavaScript files the crawler saw
    js: dict = field(default_factory=dict)                   # JavaScript monitoring results
    networks: list[dict] = field(default_factory=list)       # ASNs the target's addresses sit in
    params: dict[str, dict] = field(default_factory=dict)    # url -> parameters arjun found
    baseline: set[str] = field(default_factory=set)          # kinds recorded for the first time: not "new"

    def __post_init__(self):
        self.log = self.outdir / "pipeline.log"

    @property
    def stopped(self) -> bool:
        return runner.STOP.is_set()

    def record(self, name: str, status: str, detail: str, seconds: float = 0.0) -> None:
        self.stage_log.append({"name": name, "status": status, "detail": detail,
                               "seconds": round(seconds, 1)})
        runner.say(f"  [{name}] {status}: {detail}" + (f" ({seconds:.0f}s)" if seconds >= 1 else ""))

    def tool(self, name: str, binary: str | None = None) -> str | None:
        """Path of a stage's tool if the stage should run, otherwise record why not."""
        if name not in self.enabled:
            self.record(name, "skipped", "not enabled (profile or --skip)")
            return None
        if self.stopped:
            self.record(name, "skipped", "run was interrupted")
            return None
        path = self.bins.get(binary or name)
        if not path:
            self.record(name, "missing", f"install with: {runner.INSTALL_HINTS[binary or name]}")
        return path

    def run(self, cmd: list[str], **kw) -> runner.RunResult:
        return runner.run(cmd, self.log, **kw)

    def headers(self, flag: str) -> list[str]:
        """Custom request headers as repeated `flag value` arguments."""
        out: list[str] = []
        for h in self.opts.header:
            out += [flag, h]
        return out

    def add_host(self, name: str, source: str) -> bool:
        from .targets import is_hostname
        name = name.strip().lower().rstrip(".")
        while name.startswith("*."):
            name = name[2:]
        if not is_hostname(name):
            return False
        if not self.scope.allows(name):
            self.dropped += 1
            return False
        self.hosts.setdefault(name, {"sources": set(), "ips": [], "cname": [], "cdn": "", "wildcard": False})["sources"].add(source)
        return True

    def probeable(self, name: str) -> bool:
        """Resolving hosts worth sending traffic to. A name that only matches
        wildcard DNS is kept out unless two independent sources reported it."""
        h = self.hosts[name]
        return bool(h["ips"]) and (not h["wildcard"] or len(h["sources"]) >= 2)

    def root_of(self, host: str) -> str:
        best = ""
        for d in self.domains:
            if (host == d or host.endswith("." + d)) and len(d) > len(best):
                best = d
        return best


def write_lines(path: Path, lines) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(f"{line}\n" for line in lines))
    return path


def iter_lines(path: Path, limit: int = 1_000_000):
    """Stripped non-empty lines of a tool output file (missing file = nothing)."""
    if not path.exists():
        return
    with open(path, errors="replace") as fh:
        for i, line in enumerate(fh):
            if i >= limit:
                return
            line = line.strip()
            if line:
                yield line


def read_jsonl(path: Path) -> list[dict]:
    """JSON-lines file as dicts. A half-written last line (interrupted tool)
    is skipped instead of losing everything before it."""
    out = []
    for line in iter_lines(path):
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out


def as_list(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [v.strip() for v in value.split(",") if v.strip()]
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]
