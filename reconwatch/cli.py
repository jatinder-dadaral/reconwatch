"""Command-line entry point: validates input and runs the stages in order."""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import shutil
import signal
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path

from . import __version__, active, discovery, export, gitosint, jsmon, report, runner, scopeimport
from .context import ALL_STAGES, EXTERNAL_TOOLS, GITHUB, NO_TARGET_TRAFFIC, PROFILES, Ctx
from .db import DB
from .runner import say
from .scope import Scope
from .targets import load_targets

HEADER_RE = re.compile(r"^[A-Za-z0-9-]+:\s?[^\r\n]*$")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="reconwatch",
        description="Automated recon: give it domains and/or IP addresses, it enumerates subdomains, "
                    "resolves them, scans ports, probes web services, collects URLs and reports what is "
                    "new since the last run. Only use it on targets you are authorised to test.",
        epilog="stages: " + ", ".join(ALL_STAGES))
    p.add_argument("targets", nargs="*", metavar="TARGET", help="domain, IP address, CIDR or URL")
    p.add_argument("-l", "--list", metavar="FILE", help="file with one target per line")
    p.add_argument("-c", "--config", metavar="FILE",
                   help="TOML file of options for one programme (targets, scope, header, webhook, ...); "
                        "options on the command line win")
    p.add_argument("-n", "--name", help="workspace name (default: the target, or the list file's name)")
    p.add_argument("-o", "--output", default=os.environ.get("RECONWATCH_DATA") or "data", metavar="DIR",
                   help="base data directory (default: $RECONWATCH_DATA, else ./data; the command that "
                        "install.sh sets up points it at the project's data folder)")
    p.add_argument("-p", "--profile", choices=sorted(PROFILES), default="default",
                   help="passive: no traffic to the target; default: + tlsx, naabu, nmap, httpx, screenshots, "
                        "whatweb, katana, js, urlcheck; full: + amass, alterx/puredns, ffuf, arjun and nuclei")
    p.add_argument("--skip", default="", metavar="STAGES", help="comma-separated stages to leave out")
    p.add_argument("--only", default="", metavar="STAGES", help="run only these stages (overrides the profile)")
    p.add_argument("--scope", metavar="FILE", help="scope file; default is each domain with its subdomains and each IP")
    p.add_argument("--import-scope", metavar="PLATFORM:HANDLE",
                   help="write a draft scope file from a public programme (hackerone:HANDLE or bugcrowd:HANDLE) and exit")
    p.add_argument("-x", "--exclude", action="append", default=[], metavar="PATTERN",
                   help="out-of-scope host, *.wildcard or CIDR (repeatable)")
    p.add_argument("-y", "--authorized", action="store_true",
                   help="confirm you have permission to test the targets (skips the prompt)")
    p.add_argument("-H", "--header", action="append", default=[], metavar="'Name: value'",
                   help="header added to every web request, e.g. the one a bug bounty programme asks for")
    p.add_argument("--rate-limit", type=int, default=50, metavar="N", help="requests per second (default: 50)")
    p.add_argument("--threads", type=int, default=25, metavar="N", help="probe threads (default: 25)")
    p.add_argument("--top-ports", type=int, default=1000, metavar="N",
                   help="naabu/nmap: most common ports to check per IP (default: 1000)")
    p.add_argument("--max-ips", type=int, default=100, metavar="N",
                   help="naabu/nmap: most IPs to scan per run (default: 100)")
    p.add_argument("--exclude-ports", default="", metavar="LIST",
                   help="naabu/nmap: ports never to scan, e.g. 25,9100 (for programmes that forbid some)")
    p.add_argument("--port-rate", type=int, default=1000, metavar="N", help="naabu: packets per second (default: 1000)")
    p.add_argument("--nmap-timeout", type=int, default=90, metavar="MIN", help="naabu, nmap: stop each after MIN minutes")
    p.add_argument("--amass-timeout", type=int, default=5, metavar="MIN", help="amass: minutes per domain (default: 5)")
    p.add_argument("--archive-timeout", type=int, default=15, metavar="MIN",
                   help="gau: stop after MIN minutes (default: 15)")
    p.add_argument("--all-sources", action="store_true", help="subfinder: use all sources (slower)")
    p.add_argument("--crawl-depth", type=int, default=2, metavar="N", help="katana: crawl depth (default: 2)")
    p.add_argument("--permute-seeds", type=int, default=200, metavar="N", help="alterx: names to permute (default: 200)")
    p.add_argument("--permute-max", type=int, default=200000, metavar="N",
                   help="puredns: most permutations to resolve (default: 200000)")
    p.add_argument("--resolvers", metavar="FILE",
                   help="dnsx/puredns: file of IPv4 DNS resolvers (default: the system resolver)")
    p.add_argument("--wordlist", metavar="FILE", help="ffuf: wordlist (default: seclists/dirb common.txt)")
    p.add_argument("--ffuf-hosts", type=int, default=10, metavar="N", help="ffuf: most hosts to fuzz (default: 10)")
    p.add_argument("--url-probe-max", type=int, default=500, metavar="N",
                   help="urlcheck: most endpoints to check per run (default: 500)")
    p.add_argument("--arjun-urls", type=int, default=10, metavar="N",
                   help="arjun: most endpoints to test for hidden parameters per run (default: 10)")
    p.add_argument("--nuclei-severity", default="low,medium,high,critical", metavar="LIST",
                   help="nuclei: severities to run (default: low,medium,high,critical)")
    p.add_argument("--nuclei-templates", metavar="PATH", help="nuclei: run only this template file or directory")
    p.add_argument("--no-template-update", action="store_true",
                   help="nuclei: do not update the templates before scanning")
    p.add_argument("--nuclei-full-every", type=int, default=0, metavar="DAYS",
                   help="nuclei: scan everything every DAYS days and only new or changed services in between "
                        "(default: 0, scan everything on every run)")
    p.add_argument("--github", action="append", default=[], metavar="ORG",
                   help="GitHub organisation or user whose public repos to scan for leaked secrets, buckets and "
                        "URLs (repeatable; set GITHUB_TOKEN to raise the API rate limit)")
    p.add_argument("--github-repos", type=int, default=20, metavar="N",
                   help="github: most repositories to clone and scan per run (default: 20)")
    p.add_argument("--github-depth", type=int, default=1, metavar="N",
                   help="github: git clone depth; 0 scans the full history, slower (default: 1)")
    p.add_argument("--github-timeout", type=int, default=10, metavar="MIN",
                   help="github: stop each repository's secret scan after MIN minutes (default: 10)")
    p.add_argument("--github-include-forks", action="store_true", help="github: scan forked repositories too")
    p.add_argument("--github-keep-clones", action="store_true",
                   help="github: keep the cloned repositories and the scanners' raw output (which holds secrets "
                        "in full) instead of deleting them as each repo is scanned")
    p.add_argument("--js-max", type=int, default=300, metavar="N",
                   help="js: most JavaScript files to fetch per run (default: 300)")
    p.add_argument("--nuclei-timeout", type=int, default=60, metavar="MIN", help="nuclei: stop after MIN minutes")
    p.add_argument("--webhook", default=os.environ.get("RECONWATCH_WEBHOOK", ""), metavar="URL",
                   help="where to post what is new and failed runs: a Discord or Slack webhook, a Telegram "
                        "sendMessage URL with ?chat_id=, or ntfy+https://ntfy.sh/TOPIC (or set RECONWATCH_WEBHOOK)")
    p.add_argument("--keep", type=int, default=0, metavar="N",
                   help="keep the raw output of the newest N runs and delete older run folders "
                        "(default: 0, keep everything; the history stays in the database)")
    p.add_argument("--resume", action="store_true",
                   help="continue the last run if it was interrupted: tools that had finished are not run again")
    p.add_argument("--reviewed", action="append", default=[], metavar="ITEM",
                   help="mark a 'worth a manual look' item or a finding as reviewed and exit; give the URL, host "
                        "or port as the report shows it (repeatable; needs the target or -n)")
    p.add_argument("--unreviewed", action="append", default=[], metavar="ITEM", help="undo --reviewed and exit")
    p.add_argument("--doctor", action="store_true", help="show which tools are installed and exit")
    p.add_argument("--version", action="version", version=f"reconwatch {__version__}")
    return p


SUBFINDER_KEYS = Path.home() / ".config" / "subfinder" / "provider-config.yaml"


def subfinder_keys() -> int:
    """Number of API keys in subfinder's provider file (list items under a provider)."""
    try:
        text = SUBFINDER_KEYS.read_text(errors="replace")
    except OSError:
        return 0
    return len(re.findall(r"^\s*-\s*[^\s#]", text, re.M))


def doctor() -> int:
    missing = 0
    for name in EXTERNAL_TOOLS:
        path = runner.find_tool(name)
        missing += not path
        say(f"  {name:<12} {path or 'MISSING  ->  ' + runner.INSTALL_HINTS[name]}")
    chrome = runner.find_chrome()
    say(f"  {'chromium':<12} {chrome or 'MISSING  ->  sudo apt install chromium   (needed for screenshots)'}")
    say(f"  {'crt.sh':<12} built in (no install needed)")
    say(f"\n{missing} tool(s) missing. Missing tools are skipped during a run." if missing else "\nAll tools found.")
    if runner.find_tool("subfinder") and not subfinder_keys():
        say(f"\nwarning: subfinder has no API keys in {SUBFINDER_KEYS}, so it only uses its free sources.\n"
            "         Free-tier keys (GitHub, SecurityTrails, Chaos, VirusTotal, Shodan) find many more names:\n"
            "         https://docs.projectdiscovery.io/tools/subfinder/install#post-install-configuration")
    return 0


CONFIG_PATHS = {"list", "scope", "output", "resolvers", "wordlist", "nuclei_templates"}
CONFIG_ONLY_CLI = {"config", "doctor", "import_scope", "reviewed", "unreviewed", "resume", "help", "version"}


def load_config(path: str, parser: argparse.ArgumentParser) -> dict:
    """Options from a TOML file, checked against the command-line options they
    stand for. Keys are the long option names (dashes or underscores) plus
    `targets`; file paths are relative to the config file."""
    try:
        import tomllib
    except ImportError:
        parser.error("--config needs Python 3.11 or newer")
    try:
        data = tomllib.loads(Path(path).read_text())
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        parser.error(f"cannot read config {path}: {exc}")
    actions = {a.dest: a for a in parser._actions}
    base = Path(path).resolve().parent
    out: dict = {}
    for raw, value in data.items():
        key = raw.replace("-", "_")
        action = actions.get(key)
        if action is None or key in CONFIG_ONLY_CLI:
            parser.error(f"config {path}: unknown option {raw!r}")
        if key == "targets" or isinstance(action, argparse._AppendAction):
            good = isinstance(value, list) and all(isinstance(v, str) for v in value)
            want = "a list of strings"
        elif isinstance(action, argparse._StoreTrueAction):
            good, want = isinstance(value, bool), "true or false"
        elif action.type is int:
            good, want = isinstance(value, int) and not isinstance(value, bool), "a whole number"
        else:
            good, want = isinstance(value, str), "a string"
        if good and action.choices and value not in action.choices:
            good, want = False, "one of " + ", ".join(sorted(action.choices))
        if not good:
            parser.error(f"config {path}: {raw} must be {want}")
        if key in CONFIG_PATHS:
            value = str(base / Path(value).expanduser())
        out[key] = value
    return out


def lock_workspace(workspace: Path):
    """Take the workspace's lock, or return None if another run holds it. The
    lock goes away with the process, so a crashed run never blocks the next."""
    workspace.mkdir(parents=True, exist_ok=True)
    fh = open(workspace / ".lock", "a+")
    try:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        fh.close()
        return None
    fh.seek(0)
    fh.truncate()
    fh.write(f"{os.getpid()}\n")
    fh.flush()
    return fh


RUN_DIR_RE = re.compile(r"\d{8}-\d{6}(-\d)?")


def _run_dirs(workspace: Path) -> list[Path]:
    runs = workspace / "runs"
    if not runs.is_dir():
        return []
    return sorted(d for d in runs.iterdir() if RUN_DIR_RE.fullmatch(d.name) and d.is_dir() and not d.is_symlink())


def _state(outdir: Path, **values) -> dict:
    """Read, and with values update, the small file that says how a run ended."""
    path = outdir / "run.json"
    try:
        state = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        state = {}
    if values:
        state.update(values)
        path.write_text(json.dumps(state) + "\n")
    return state if isinstance(state, dict) else {}


def prune_runs(workspace: Path, keep: int, current: Path) -> int:
    """Delete the oldest run folders beyond the newest `keep`. Returns how many."""
    runs = _run_dirs(workspace)
    removed = 0
    for old in runs[: max(0, len(runs) - keep)]:
        if old != current:
            shutil.rmtree(old, ignore_errors=True)
            removed += 1
    return removed


def _stages(value: str, parser: argparse.ArgumentParser) -> set[str]:
    names = {s.strip().lower() for s in value.split(",") if s.strip()}
    bad = names - set(ALL_STAGES)
    if bad:
        parser.error(f"unknown stage(s): {', '.join(sorted(bad))}. Choose from: {', '.join(ALL_STAGES)}")
    return names


def _confirm(targets: list[str]) -> bool:
    if not sys.stdin.isatty():
        say("error: not running interactively; pass --authorized to confirm you have permission "
            "to test these targets.")
        return False
    shown = ", ".join(targets[:5]) + (f" and {len(targets) - 5} more" if len(targets) > 5 else "")
    say(f"\nThis will send traffic to: {shown}")
    say("Only continue if you own the targets or they are in the published scope of a programme.")
    try:
        return input("Type 'yes' to confirm: ").strip().lower() == "yes"
    except (EOFError, KeyboardInterrupt):
        say()
        return False


def webhook_request(webhook: str, text: str) -> urllib.request.Request:
    """The HTTP request that delivers `text` to a Discord, Slack, Telegram or ntfy target."""
    host = urllib.parse.urlsplit(webhook.removeprefix("ntfy+")).hostname or ""
    if webhook.startswith("ntfy+") or host.startswith("ntfy."):
        # ntfy: plain text body, the first line as the notification title.
        title, _, rest = text.partition("\n")
        return urllib.request.Request(
            webhook.removeprefix("ntfy+"), data=(rest.strip() or title)[:3900].encode(),
            headers={"Title": title.encode("ascii", "replace").decode()[:200], "User-Agent": "reconwatch"})
    if host == "api.telegram.org":
        # https://api.telegram.org/bot<token>/sendMessage?chat_id=<id>
        parts = urllib.parse.urlsplit(webhook)
        chat = urllib.parse.parse_qs(parts.query).get("chat_id", [""])[0]
        payload = {"chat_id": chat, "text": text[:4000], "disable_web_page_preview": True}
        webhook = urllib.parse.urlunsplit(parts._replace(query=""))
    else:
        payload = {"content": text[:1900], "text": text[:1900]}      # Discord reads `content`, Slack `text`
    return urllib.request.Request(webhook, data=json.dumps(payload).encode(),
                                  headers={"Content-Type": "application/json", "User-Agent": "reconwatch"})


def triage(workspace: Path, mark: list[str], unmark: list[str]) -> int:
    """--reviewed / --unreviewed: keep a checked item out of the way in later reports."""
    if not (workspace / "recon.db").is_file():
        say(f"error: no workspace at {workspace}; give the same target or -n NAME as in the runs")
        return 1
    db = DB(workspace / "recon.db")
    known = list(db.data("attention")) + list(db.data("finding"))
    code = 0
    for item, add in [(i, True) for i in mark] + [(i, False) for i in unmark]:
        # "item: why" for things worth a look, "template @ url" for findings.
        keys = [k for k in known if k == item or k.startswith(item + ": ") or k.endswith(" @ " + item)]
        if not keys:
            say(f"  no item or finding matches {item!r}; copy it from the report's Item or Matched at column")
            code = 1
        elif add:
            db.upsert(db.last_run_id(), "reviewed", {k: {} for k in keys})
        else:
            db.delete("reviewed", keys)
        for k in keys:
            say(f"  {'reviewed' if add else 'not reviewed'}: {k}")
    db.close()
    say("The next run's report shows the change.")
    return code


def notify(webhook: str, text: str) -> str:
    """Post the diff or a failure notice to the webhook."""
    req = webhook_request(webhook, text)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return f"sent (HTTP {resp.status})"
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return f"failed: {exc}"


def _on_sigint(signum, frame):
    if runner.STOP.is_set():
        raise KeyboardInterrupt
    runner.STOP.set()
    say("\nCtrl-C: stopping the running tool and writing the report. Press again to quit immediately.")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.config:
        config = load_config(args.config, parser)
        targets_from_config = config.pop("targets", [])
        parser.set_defaults(**config)
        args = parser.parse_args(argv)
        # Targets on the command line (or a list file given there) replace the file's.
        if not args.targets and (not args.list or "list" in config):
            args.targets = targets_from_config
    if args.doctor:
        return doctor()
    if args.import_scope:
        return scopeimport.run(args.import_scope, say)
    if args.reviewed or args.unreviewed:
        name = args.name or (args.targets[0] if args.targets else "")
        if not name:
            parser.error("--reviewed needs the workspace: give the target or -n NAME")
        if not args.name:
            try:
                name = load_targets(args.targets[:1], None)[0].value
            except (ValueError, IndexError) as exc:
                parser.error(str(exc))
        return triage(Path(args.output) / re.sub(r"[^A-Za-z0-9._-]", "_", name), args.reviewed, args.unreviewed)

    # ---- validate input --------------------------------------------------
    enabled = _stages(args.only, parser) or set(PROFILES[args.profile])
    enabled -= _stages(args.skip, parser)
    if not enabled:
        parser.error("no stages left to run")
    # GitHub OSINT sends no traffic to a target and can stand alone: scanning an
    # org's repos for leaks needs no domain. Allow a target-less run only when
    # GitHub OSINT is the only thing enabled and an --github org is given.
    github_only = bool(args.github) and enabled <= set(GITHUB)
    if not args.targets and not args.list:
        if enabled <= set(GITHUB) and not args.github:
            parser.error("a GitHub-only run needs --github ORG")
        if not github_only:
            parser.error("give at least one target or --list FILE")
    if args.list and not Path(args.list).is_file():
        parser.error(f"list file not found: {args.list}")
    try:
        targets = load_targets(args.targets, args.list)
    except ValueError as exc:
        parser.error(str(exc))
    if not targets and not github_only:
        parser.error("no targets found in the input")
    for name in ("rate_limit", "threads", "top_ports", "max_ips", "amass_timeout", "crawl_depth", "ffuf_hosts",
                 "js_max", "port_rate", "url_probe_max", "arjun_urls", "github_repos", "github_timeout"):
        if getattr(args, name) < 1:
            parser.error(f"--{name.replace('_', '-')} must be at least 1")
    for name in ("keep", "nuclei_full_every", "github_depth"):
        if getattr(args, name) < 0:
            parser.error(f"--{name.replace('_', '-')} cannot be negative")
    if not re.fullmatch(r"(\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*)?", args.exclude_ports):
        parser.error(f"invalid --exclude-ports {args.exclude_ports!r}; expected e.g. 25,9100 or 8000-8100")
    if args.resolvers and not Path(args.resolvers).is_file():
        parser.error(f"resolvers file not found: {args.resolvers}")
    severities = {s.strip().lower() for s in args.nuclei_severity.split(",") if s.strip()}
    if not severities or severities - {"info", "low", "medium", "high", "critical", "unknown"}:
        parser.error(f"invalid --nuclei-severity: {args.nuclei_severity}")
    args.nuclei_severity = ",".join(sorted(severities))
    for h in args.header:
        if not HEADER_RE.match(h):
            parser.error(f"invalid --header {h!r}; expected 'Name: value'")
    if args.webhook and not args.webhook.lower().removeprefix("ntfy+").startswith("https://"):
        parser.error("--webhook must be an https:// URL")

    domains = list(dict.fromkeys(t.value for t in targets if t.kind == "domain"))
    ips = list(dict.fromkeys(t.value for t in targets if t.kind == "ip"))
    try:
        scope = (Scope.from_file(args.scope, args.exclude) if args.scope
                 else Scope.for_targets(targets, args.exclude))
    except (OSError, ValueError) as exc:
        parser.error(f"cannot load scope: {exc}")
    # A domain the scope only covers below (*.example.com) is still a valid
    # starting point: it is used to find subdomains and is never probed itself.
    seed_only = [t.value for t in targets if t.kind == "domain" and not scope.allows(t.value)
                 and scope.covers_part_of(t.value) and not scope.excludes.match(t.value)]
    out_of_scope = [t.value for t in targets if not scope.allows(t.value) and t.value not in seed_only]
    if out_of_scope:
        parser.error(f"target(s) outside the scope: {', '.join(out_of_scope[:5])}")

    if args.name:
        label = args.name
    elif args.list and not args.targets:
        label = Path(args.list).stem
    elif targets:
        label = targets[0].value
    else:
        label = args.github[0]   # a GitHub-only run is named after its first org
    label = re.sub(r"[^A-Za-z0-9._-]", "_", label)

    say(f"reconwatch {__version__}")
    if seed_only:
        say(f"note: {', '.join(seed_only)} is not in the scope itself, only names under it: "
            "used to find subdomains, never probed.")
    if enabled - NO_TARGET_TRAFFIC and not args.authorized and not _confirm([t.value for t in targets]):
        say("Aborted: authorisation not confirmed.")
        return 1

    # Two runs in one workspace would mix their results in the database, so a
    # scheduled run that finds the previous one still going does not start.
    workspace = Path(args.output) / label
    lock = lock_workspace(workspace)
    if lock is None:
        say(f"Another reconwatch run is using {workspace}; not starting a second one.")
        return 75
    try:
        return _run(args, targets, domains, ips, scope, enabled, label, workspace)
    finally:
        lock.close()


def _run(args, targets, domains, ips, scope, enabled, label, workspace) -> int:
    # ---- workspace -------------------------------------------------------
    started = datetime.now().astimezone()
    t0 = time.monotonic()
    db = DB(workspace / "recon.db")
    outdir, run_id = None, 0
    if args.resume:
        # Only the newest run can be continued, and only if it did not finish:
        # stopped with Ctrl-C ("interrupted") or killed outright ("running").
        last = (_run_dirs(workspace) or [None])[-1]
        state = _state(last) if last else {}
        info = db.run_info(state.get("run_id", 0)) if state.get("status") in ("running", "interrupted") else None
        if info:
            outdir, run_id = last, state["run_id"]
            started = datetime.fromisoformat(info["started"])
        else:
            say("Nothing to resume: the last run finished. Starting a new one.")
    resuming = outdir is not None
    if not resuming:
        outdir = workspace / "runs" / f"{started:%Y%m%d-%H%M%S}"
        for n in range(2, 10):             # a second run within the same second gets its own folder
            if not outdir.exists():
                break
            outdir = outdir.with_name(f"{started:%Y%m%d-%H%M%S}-{n}")
        outdir.mkdir(parents=True, exist_ok=True)
        run_id = db.start_run(started.isoformat(timespec="seconds"), [t.value for t in targets], args.profile)
    _state(outdir, run_id=run_id, status="running")
    bins = {name: runner.find_tool(name) for name in EXTERNAL_TOOLS}
    ctx = Ctx(opts=args, domains=domains, ips=ips, scope=scope, outdir=outdir, db=db, run_id=run_id,
              enabled=enabled, bins=bins, resume=resuming,
              extra_probe=[f"{t.value}:{t.port}" for t in targets if t.port])
    with open(ctx.log, "a") as log:
        log.write(f"reconwatch {__version__} {'resumed' if resuming else 'started'} "
                  f"{datetime.now().astimezone().isoformat(timespec='seconds')}\n")
    if resuming:
        say(f"resuming: run #{run_id} from {started:%Y-%m-%d %H:%M}; tools that had finished are not run again")

    say(f"targets : {len(domains)} domain(s), {len(ips)} IP(s)")
    say(f"scope   : {scope.describe()[:300]}")
    say(f"stages  : {', '.join(s for s in ALL_STAGES if s in enabled)}")
    say(f"output  : {outdir}\n")

    runner.STOP.clear()
    previous = signal.signal(signal.SIGINT, _on_sigint)
    try:
        for title, stage in (
            ("Ownership", discovery.whois_stage),
            ("Subdomain enumeration", discovery.subdomain_stage),
            ("Permutations", discovery.permute_stage),
            ("GitHub OSINT", gitosint.github_stage),
            ("DNS resolution", discovery.resolve_stage),
            ("TLS certificates", discovery.tls_stage),
            ("Networks", discovery.network_stage),
            ("Port scan", active.nmap_stage),
            ("Web probing and screenshots", active.probe_stage),
            ("Technology fingerprinting", active.whatweb_stage),
            ("URL collection", active.urls_stage),
            ("JavaScript", jsmon.js_stage),
            ("Endpoint liveness", active.urlcheck_stage),
            ("Content discovery", active.ffuf_stage),
            ("Parameter discovery", active.arjun_stage),
            ("Vulnerability checks", active.nuclei_stage),
        ):
            say(f"== {title}")
            stage(ctx)
    except KeyboardInterrupt:
        say("Stopped.")
    finally:
        signal.signal(signal.SIGINT, previous)
    interrupted = runner.STOP.is_set()

    # ---- report ----------------------------------------------------------
    say("== Report")
    db.finish_run(run_id, datetime.now().astimezone().isoformat(timespec="seconds"))
    summary = report.build_summary(ctx, {
        "workspace": label, "run_id": run_id, "targets": [t.value for t in targets],
        "scope": scope.describe(), "profile": args.profile if not args.only else "custom",
        "started": started.isoformat(timespec="seconds"),
        "duration_seconds": round(time.monotonic() - t0, 1), "interrupted": interrupted,
    })
    paths = report.write_reports(outdir, summary)
    export.write_exports(outdir, summary, scope)
    _state(outdir, status="interrupted" if interrupted else "complete")
    latest = workspace / "latest"
    try:
        if latest.is_symlink() or latest.exists():
            latest.unlink()
        latest.symlink_to(outdir.relative_to(workspace), target_is_directory=True)
    except OSError:
        pass

    c, d = summary["counts"], summary["diff"]
    say(f"\nDone in {summary['duration_seconds']}s" + (" (interrupted, partial results)" if interrupted else ""))
    say(f"  subdomains : {c['subdomains']} ({c['resolved']} resolve)")
    say(f"  open ports : {c['open_ports']}")
    say(f"  live web   : {c['live']}")
    say(f"  URLs       : {c['urls']} ({c['interesting_urls']} interesting endpoints)")
    if "nuclei" in enabled:
        say(f"  findings   : {c['findings']}")
    if d["first_run"]:
        say("  new        : first run, baseline saved")
    else:
        say(f"  changes    : {d['total_new']} since the last run")
        if d["total_new"]:
            say("\n" + report.diff_text(summary))
    say(f"  report     : {paths['html']}")
    say(f"               {paths['markdown']}")
    say(f"  exports    : {outdir / 'export'} (Burp scope, CSV)")
    if ctx.reused:
        say(f"  resumed    : kept the output of {ctx.reused} tool runs that had already finished")
    if args.keep:
        removed = prune_runs(workspace, args.keep, outdir)
        if removed:
            say(f"  retention  : deleted {removed} older run folder{'' if removed == 1 else 's'} (--keep {args.keep})")
    db.close()

    failed = [st["name"] for st in ctx.stage_log if st["status"].startswith("failed")]
    if failed:
        say(f"  warning    : {', '.join(failed)} did not finish cleanly; see {ctx.log}")
    if args.webhook:
        # A monitor that breaks silently looks the same as one with nothing to
        # report, so a run that did not finish cleanly raises an alert too.
        parts = []
        if failed or interrupted:
            problem = "was interrupted" if interrupted else f"had failing stages: {', '.join(failed)}"
            parts.append(f"reconwatch: {label} run #{run_id} {problem}. Results may be incomplete.")
        if not d["first_run"] and d["total_new"]:
            parts.append(report.diff_text(summary))
        if parts:
            say(f"  webhook    : {notify(args.webhook, chr(10).join(parts))}")
    return 130 if interrupted else (1 if failed else 0)
