"""Shared state passed from stage to stage during one run."""

from __future__ import annotations

import hashlib
import json
import threading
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
# github clones the org's own public repositories; it never touches the target
# and only runs when --github names an organisation, so it sits in every profile.
GITHUB = ["github"]
ALL_STAGES = PASSIVE + ACTIVE + HEAVY + GITHUB
NO_TARGET_TRAFFIC = set(PASSIVE) | {"amass"} | set(GITHUB)   # running only these needs no authorisation prompt
PROFILES = {
    "passive": PASSIVE + GITHUB,
    "default": PASSIVE + ACTIVE + GITHUB,
    "full": PASSIVE + ACTIVE + HEAVY + GITHUB,
}
# "screenshots", "js" and "urlcheck" are done with httpx, "crtsh" is built in,
# and the "github" stage uses git plus a secret scanner, not a tool of its name.
EXTERNAL_TOOLS = ([t for t in ALL_STAGES if t not in ("crtsh", "screenshots", "js", "urlcheck", "github")]
                  + ["puredns", "massdns", "git", "trufflehog", "gitleaks"])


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
    git: dict = field(default_factory=dict)                  # GitHub OSINT results
    baseline: set[str] = field(default_factory=set)          # kinds recorded for the first time: not "new"
    resume: bool = False                                     # continuing an interrupted run in the same folder
    reused: int = 0                                          # commands whose earlier output was kept

    def __post_init__(self):
        self.log = self.outdir / "pipeline.log"
        self._journal_path = self.outdir / "commands.jsonl"
        self._journal_lock = threading.Lock()
        # Commands that finished cleanly in an earlier attempt at this run,
        # with the state of their input files at the time.
        self._journal = {json.dumps(e["cmd"]): e["inputs"] for e in read_jsonl(self._journal_path)
                         if isinstance(e.get("cmd"), list) and isinstance(e.get("inputs"), dict)} if self.resume else {}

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

    def _inputs(self, cmd: list[str], stdin_file: Path | None) -> dict[str, str]:
        """Digest of every file in the run folder that the command names. Lines
        are sorted first: the order of a target list does not change the result."""
        found: dict[str, str] = {}
        for arg in [*cmd[1:], *([str(stdin_file)] if stdin_file else [])]:
            for cand in {arg, arg.partition("=")[2]}:        # also --flag=PATH
                path = Path(cand) if cand else None
                if path and self.outdir in path.parents and path.is_file():
                    found[cand] = hashlib.sha256(b"\n".join(sorted(path.read_bytes().splitlines()))).hexdigest()
        return found

    def run(self, cmd: list[str], **kw) -> runner.RunResult:
        """Run a tool. In a resumed run, a command that already finished with
        the same arguments and the same input files is not run again; the stage
        reads the output it left behind."""
        key = json.dumps(cmd)
        before = self._inputs(cmd, kw.get("stdin_file"))
        known = self._journal.get(key)
        if known is not None and all(before.get(path) == digest for path, digest in known.items()):
            with self._journal_lock:
                self.reused += 1
            with open(self.log, "a") as log:
                log.write(f"\n# reused the finished output of: {' '.join(cmd)}\n")
            return runner.RunResult(0, 0.0, reused=True)
        res = runner.run(cmd, self.log, **kw)
        if res.status == "ok":
            # A file the command changed is its output, not an input.
            after = self._inputs(cmd, kw.get("stdin_file"))
            inputs = {path: digest for path, digest in before.items() if after.get(path) == digest}
            with self._journal_lock, open(self._journal_path, "a") as fh:
                fh.write(json.dumps({"cmd": cmd, "inputs": inputs}) + "\n")
        return res

    def keep(self, name: str, value: str) -> str:
        """A value made up once per run and read back when the run is resumed."""
        path = self.outdir / f".{name}"
        if self.resume and path.is_file():
            return path.read_text().strip() or value
        path.write_text(value + "\n")
        return value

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
