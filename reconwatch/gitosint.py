"""GitHub OSINT: look at an organisation's own public repositories for secrets
it leaked, cloud storage buckets and URLs that widen the attack surface.

This never touches the target's own servers. It lists the org's public repos
through the GitHub API, shallow-clones a capped, rotating set of them, and runs
trufflehog (or gitleaks) plus a small pass of our own for buckets and in-scope
URLs. Everything read out of a repo is treated as hostile text, and a secret is
only ever shown shortened, in the report, the JSON and the webhook alike. Each
clone and the scanner's raw output (which holds secrets in full) are deleted as
soon as that repo is scanned, unless --github-keep-clones asks to keep them.

Lockfile checksums, image data and documentation keys (AKIAIOSFODNN7EXAMPLE)
look like secrets to every scanner. Unless verified live, they are left out of
the report and listed under "noise" in summary.json so they can be checked.

Scope still applies: only the organisations you name with --github are looked
at, and a hostname found in code only joins the run if the scope allows it.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

from . import runner
from .context import Ctx, as_list, read_jsonl
from .jsmon import SECRETS, redact

API = "https://api.github.com"
MAX_PAGES = 10            # up to 1000 repos listed per org
MAX_FILE = 2_000_000      # a single file larger than this is not grepped
MAX_REPO_BYTES = 80_000_000   # stop grepping a repo once this much has been read
SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", ".next", "__pycache__"}
# Binary and obviously-not-secrets files are not read.
SKIP_EXT = {"png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "mp4", "mp3", "mov", "avi", "pdf", "zip",
            "gz", "tar", "tgz", "7z", "rar", "bz2", "xz", "jar", "war", "woff", "woff2", "ttf", "eot",
            "otf", "class", "so", "dll", "dylib", "bin", "exe", "wasm", "lock", "min.js", "map"}

# Cloud storage locations. The group is the bucket or account name.
BUCKETS = [
    ("S3 bucket", re.compile(r"\bs3://([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])\b", re.I)),
    ("S3 bucket", re.compile(r"\b([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])\.s3[.\-][a-z0-9.\-]*amazonaws\.com\b", re.I)),
    ("S3 bucket", re.compile(r"\bs3[.\-][a-z0-9.\-]*amazonaws\.com/([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])\b", re.I)),
    ("GCS bucket", re.compile(r"\bgs://([a-z0-9][a-z0-9._\-]{1,61}[a-z0-9])\b", re.I)),
    ("GCS bucket", re.compile(r"\b([a-z0-9][a-z0-9._\-]{1,61}[a-z0-9])\.storage\.googleapis\.com\b", re.I)),
    ("GCS bucket", re.compile(r"\bstorage\.googleapis\.com/([a-z0-9][a-z0-9._\-]{1,61}[a-z0-9])\b", re.I)),
    ("Azure blob", re.compile(r"\b([a-z0-9]{3,24})\.blob\.core\.windows\.net\b", re.I)),
    ("DigitalOcean Space", re.compile(r"\b([a-z0-9][a-z0-9.\-]{1,62})\.[a-z0-9\-]+\.digitaloceanspaces\.com\b", re.I)),
]
URL = re.compile(r"""https?://[^\s"'`<>)\]}\\]{4,300}""")

# A scanner hit in one of these files is a checksum or drawing data, not a
# credential: lockfiles are full of integrity hashes and SVG paths are long
# strings of letters and digits.
LOCKFILES = {"yarn.lock", "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "gemfile.lock",
             "poetry.lock", "pipfile.lock", "cargo.lock", "composer.lock", "go.sum", "packages.lock.json",
             "podfile.lock", "pubspec.lock", "mix.lock", "flake.lock", "bun.lock"}
ASSET_EXT = tuple("." + e for e in ("svg", "png", "jpg", "jpeg", "gif", "ico", "webp", "pdf", "woff", "woff2",
                                    "ttf", "eot", "otf", "map", "snap"))
# Documentation keys (AWS's AKIAIOSFODNN7EXAMPLE) and placeholders.
PLACEHOLDER = re.compile(r"example|sample|dummy|placeholder|changeme|your[_-]?(api[_-]?)?(key|token|secret)"
                         r"|x{6,}|0{12,}|<[^>]*>|\$\{", re.I)
# Bucket "names" that are ordinary words, so they come from documentation,
# SDK models or tests (s3.amazonaws.com/doc/2006-03-01/) rather than from a
# bucket the organisation owns. Real bucket names are globally unique.
GENERIC_BUCKETS = {"bucket", "buckets", "mybucket", "my-bucket", "bucketname", "bucket-name", "yourbucket",
                   "your-bucket", "doc", "docs", "logging", "logs", "log", "metadata", "data", "test", "tests",
                   "tmp", "temp", "files", "file", "assets", "static", "backup", "backups", "images", "uploads",
                   "name", "path", "key", "foo", "bar", "baz", "s3", "aws", "public", "private", "default",
                   "latest", "awsexamplebucket", "examplebucket"}
PLACEHOLDER_BUCKET = re.compile(r"example|demo|sample|placeholder|dummy|fake|^your-|-name$|^test-?bucket", re.I)


def noise(raw: str, file: str, verified: bool) -> str:
    """Why a secret finding is very likely not a real credential, or "".
    A verified finding is never noise, wherever it was found."""
    if verified:
        return ""
    name = Path(file).name.lower() if file else ""
    if name in LOCKFILES:
        return "lockfile checksum"
    if name.endswith(ASSET_EXT):
        return "image or asset data"
    if raw and PLACEHOLDER.search(raw):
        return "example or placeholder value"
    return ""


def real_bucket(name: str) -> bool:
    """False for names that are words, dates or placeholders rather than a
    bucket someone owns."""
    n = name.lower().strip(".-")
    return (n not in GENERIC_BUCKETS and bool(re.search(r"[a-z]", n))     # "2006-03-01" is an API version
            and not PLACEHOLDER_BUCKET.search(n))


def _safe(full_name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", full_name)


def fetch_repos(org: str, token: str = "") -> tuple[list[dict], str]:
    """The org's (or user's) public repositories, newest push first, and "" or
    an error line. Pure HTTP so a test can stand in for it."""
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "reconwatch",
               "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    repos: list[dict] = []
    for owner_kind in ("orgs", "users"):
        page_error = ""
        for page in range(1, MAX_PAGES + 1):
            url = f"{API}/{owner_kind}/{org}/repos?per_page=100&page={page}&sort=pushed&type=sources"
            req = urllib.request.Request(url, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    batch = json.load(resp)
            except urllib.error.HTTPError as exc:
                if exc.code == 404 and owner_kind == "orgs":
                    break                      # not an org; try it as a user
                page_error = f"GitHub API {exc.code} for {org}" + (
                    "; set GITHUB_TOKEN to raise the rate limit" if exc.code == 403 else "")
                return repos, page_error
            except (urllib.error.URLError, OSError, ValueError) as exc:
                return repos, f"GitHub API error for {org}: {exc}"
            if not isinstance(batch, list) or not batch:
                break
            for r in batch:
                if isinstance(r, dict) and r.get("full_name"):
                    repos.append({
                        "full_name": str(r["full_name"]), "clone_url": str(r.get("clone_url") or ""),
                        "pushed_at": str(r.get("pushed_at") or ""), "fork": bool(r.get("fork")),
                        "archived": bool(r.get("archived")), "size": int(r.get("size") or 0),
                        "html_url": str(r.get("html_url") or ""),
                    })
            if len(batch) < 100:
                break
        if repos or owner_kind == "users":
            return repos, ""
    return repos, ""


def _text_files(root: Path):
    """Relative path and bytes of each smallish text file in a clone."""
    budget = MAX_REPO_BYTES
    for path in sorted(root.rglob("*")):
        if budget <= 0:
            return
        if path.is_symlink() or not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts[:-1]):
            continue
        name = path.name.lower()
        if any(name.endswith("." + ext) or name.endswith(ext) for ext in SKIP_EXT):
            continue
        try:
            if path.stat().st_size > MAX_FILE:
                continue
            data = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in data[:4096]:          # looks binary
            continue
        budget -= len(data)
        yield str(path.relative_to(root)), data.decode("utf-8", "replace")


def scan_tree(root: Path, scope) -> dict:
    """Buckets, in-scope URLs and hostnames, and a backup secret sweep over a
    clone's working tree. Pure over the filesystem, so it is unit-testable."""
    buckets: dict[str, dict] = {}
    urls: dict[str, dict] = {}
    secrets: list[tuple[str, str, str]] = []
    hosts: set[str] = set()
    hidden = 0
    for rel, body in _text_files(root):
        for kind, pattern in BUCKETS:
            for m in pattern.finditer(body):
                if real_bucket(m.group(1)):
                    buckets.setdefault(m.group(1).lower(), {"kind": kind, "file": rel})
        for m in URL.finditer(body):
            u = m.group(0).rstrip(".,);'\"")
            try:
                host = (urlsplit(u).hostname or "").lower()
            except ValueError:
                continue   # a string the URL regex matched but urlsplit rejects (e.g. a bad IPv6 literal)
            if host and scope.allows(u):
                urls.setdefault(u, {"file": rel})
                hosts.add(host)
        for label, pattern in SECRETS:
            for m in pattern.finditer(body):
                if noise(m.group(1), rel, False):
                    hidden += 1
                else:
                    secrets.append((label, redact(m.group(1)), rel))
    return {"buckets": buckets, "urls": urls, "secrets": secrets, "hosts": hosts, "hidden": hidden}


def parse_trufflehog(path: Path) -> list[dict]:
    """trufflehog --json: one finding per line. The secret is shortened here;
    the raw value is never kept."""
    out: list[dict] = []
    for rec in read_jsonl(path):
        detector = str(rec.get("DetectorName") or rec.get("DetectorType") or "secret")
        raw = str(rec.get("Raw") or rec.get("RawV2") or "")
        meta = rec.get("SourceMetadata") if isinstance(rec.get("SourceMetadata"), dict) else {}
        data = meta.get("Data") if isinstance(meta.get("Data"), dict) else {}
        src = next((v for v in data.values() if isinstance(v, dict)), {})
        file, verified = str(src.get("file") or src.get("path") or ""), bool(rec.get("Verified"))
        out.append({"detector": detector, "value": redact(raw) if raw else "", "verified": verified,
                    "file": file, "link": str(src.get("link") or ""),
                    "line": src.get("line") if isinstance(src.get("line"), int) else None,
                    "noise": noise(raw, file, verified)})
    return out


def parse_gitleaks(path: Path) -> list[dict]:
    """gitleaks --report-format json: a JSON array of findings."""
    try:
        records = json.loads(path.read_text(errors="replace"))
    except (OSError, json.JSONDecodeError):
        return []
    out: list[dict] = []
    for r in records if isinstance(records, list) else []:
        if not isinstance(r, dict):
            continue
        raw, file = str(r.get("Secret") or ""), str(r.get("File") or "")
        out.append({"detector": str(r.get("RuleID") or "secret"), "value": redact(raw),
                    "verified": False, "file": file,
                    "link": "", "line": r.get("StartLine") if isinstance(r.get("StartLine"), int) else None,
                    "noise": noise(raw, file, False)})
    return out


# Clones and the scanners' raw output (which holds every secret in full) are
# deleted as soon as a repo is scanned, so neither is run through the resume
# journal: a resumed run reads the saved, redacted result instead.
def _clone(ctx: Ctx, git: str, repo: dict, dest: Path, depth: int) -> bool:
    if dest.exists():                 # kept from an earlier, interrupted pass (--github-keep-clones)
        return any(dest.iterdir())
    depth_args = ["--depth", str(depth), "--single-branch"] if depth else []
    res = runner.run([git, "-c", "core.hooksPath=/dev/null", "clone", "--quiet", "--no-tags",
                      *depth_args, repo["clone_url"], str(dest)], ctx.log,
                     env={"GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "/bin/true"}, timeout=300, quiet=True)
    return res.status == "ok" and dest.is_dir()


def _raw_outputs(work: Path, repo: dict) -> tuple[Path, Path]:
    return (work / f"{_safe(repo['full_name'])}.trufflehog.jsonl",
            work / f"{_safe(repo['full_name'])}.gitleaks.json")


def _scan_secrets(ctx: Ctx, repo: dict, dest: Path, work: Path) -> list[dict]:
    """Run the installed secret scanner over one clone and return its findings."""
    th, gl = ctx.bins.get("trufflehog"), ctx.bins.get("gitleaks")
    tmo = ctx.opts.github_timeout * 60
    th_out, gl_out = _raw_outputs(work, repo)
    if th:
        runner.run([th, "git", "file://" + str(dest.resolve()), "--json", "--no-update",
                    "--results=verified,unverified"], ctx.log, stdout_file=th_out, quiet=True, timeout=tmo)
        found = parse_trufflehog(th_out)
    elif gl:
        runner.run([gl, "dir", str(dest), "--report-format", "json", "--report-path", str(gl_out),
                    "--no-banner", "--exit-code", "0"], ctx.log, quiet=True, timeout=tmo)
        found = parse_gitleaks(gl_out)
    else:
        return []
    # gitleaks reports absolute paths; keep only the path inside the repo so a
    # run's temporary directory never ends up in the report.
    for f in found:
        file = f.get("file", "")
        if file and os.path.isabs(file):
            try:
                f["file"] = os.path.relpath(file, dest)
            except ValueError:
                f["file"] = os.path.basename(file)
    return found


def _scan_repo(ctx: Ctx, git: str, repo: dict, clones: Path, work: Path) -> dict | None:
    """Clone, scan and (unless --github-keep-clones) delete one repo. Returns
    its redacted findings, which are also saved so that a resumed run does not
    clone the repo again. None if it could not be cloned or the run stopped."""
    saved = work / f"{_safe(repo['full_name'])}.result.json"
    if saved.is_file():
        try:
            return json.loads(saved.read_text())
        except (OSError, ValueError):
            pass
    dest = clones / _safe(repo["full_name"])
    try:
        if not _clone(ctx, git, repo, dest, ctx.opts.github_depth):
            return None
        found = _scan_secrets(ctx, repo, dest, work)
        tree = scan_tree(dest, ctx.scope)
        if ctx.stopped:               # the scan was cut short: do it again on --resume
            return None
        result = {"secrets": found, "buckets": tree["buckets"], "urls": tree["urls"],
                  "local": tree["secrets"], "hosts": sorted(tree["hosts"]), "hidden": tree["hidden"]}
        saved.write_text(json.dumps(result))
        return result
    finally:
        if not ctx.opts.github_keep_clones:
            shutil.rmtree(dest, ignore_errors=True)
            for raw in _raw_outputs(work, repo):
                raw.unlink(missing_ok=True)


def github_stage(ctx: Ctx) -> None:
    if "github" not in ctx.enabled:
        return
    orgs = as_list(getattr(ctx.opts, "github", None))
    if not orgs:
        ctx.record("github", "skipped", "no organisation given (use --github ORG)")
        return
    if ctx.stopped:
        ctx.record("github", "skipped", "run was interrupted")
        return
    token = os.environ.get("GITHUB_TOKEN", "")

    # ---- list every public repo, so a newly created one is a change on its own
    inventory: dict[str, dict] = {}
    errors = []
    for org in orgs:
        repos, err = fetch_repos(org, token)
        if err:
            errors.append(err)
        for r in repos:
            inventory[r["full_name"]] = r
    ctx.db.upsert(ctx.run_id, "repo", {name: {"url": r["html_url"], "pushed": r["pushed_at"], "fork": r["fork"]}
                                       for name, r in inventory.items()})
    if not inventory:
        ctx.record("github", "failed" if errors else "skipped", errors[0] if errors
                   else "no public repositories found for " + ", ".join(orgs))
        return

    git = ctx.bins.get("git")
    if not git:
        ctx.record("github", "missing", f"git not found; listed {len(inventory)} repos but cannot scan them")
        ctx.git = {"repos": len(inventory), "scanned": 0, "secrets": [], "buckets": [], "urls": []}
        return

    # ---- pick a capped, rotating set to clone: forks/archived left out, then
    # repos never scanned first, then the ones pushed most recently.
    opts = ctx.opts
    candidates = [r for r in inventory.values()
                  if (opts.github_include_forks or not r["fork"]) and not r["archived"] and r["clone_url"]]
    scanned_before = ctx.db.last_runs("github_scanned", ctx.run_id)
    candidates.sort(key=lambda r: (scanned_before.get(r["full_name"], 0), r["pushed_at"]), reverse=True)
    candidates.sort(key=lambda r: r["full_name"] in scanned_before)   # unscanned first, order kept otherwise
    over = max(0, len(candidates) - opts.github_repos)
    chosen = candidates[: opts.github_repos]

    clones = ctx.outdir / "github"
    work = ctx.outdir / "github_scan"
    work.mkdir(parents=True, exist_ok=True)
    secrets: dict[str, dict] = {}
    buckets: dict[str, dict] = {}
    git_urls: dict[str, dict] = {}
    done: dict[str, dict] = {}
    noisy: list[dict] = []           # likely false positives: kept in summary.json, out of the report
    hidden = 0
    for repo in chosen:
        if ctx.stopped:
            break
        res = _scan_repo(ctx, git, repo, clones, work)
        if res is None:
            continue
        for f in res["secrets"]:
            entry = {**f, "repo": repo["full_name"], "link": f["link"] or repo["html_url"]}
            if f.get("noise"):
                noisy.append(entry)
                continue
            key = f"{f['detector']} {f['value']} in {repo['full_name']}" + (f":{f['file']}" if f["file"] else "")
            secrets.setdefault(key, entry)
        hidden += res["hidden"]
        for name, info in res["buckets"].items():
            buckets.setdefault(name, {**info, "repo": repo["full_name"]})
        for u, info in res["urls"].items():
            git_urls.setdefault(u, {**info, "repo": repo["full_name"]})
        for label, shown, rel in res["local"]:
            key = f"{label} {shown} in {repo['full_name']}:{rel}"
            secrets.setdefault(key, {"detector": label, "value": shown, "verified": False, "file": rel,
                                     "link": repo["html_url"], "line": None, "repo": repo["full_name"]})
        # Hostnames in the org's code are part of the attack surface; the scope
        # check in add_host keeps third-party domains out.
        for host in res["hosts"]:
            ctx.add_host(host, "github")
        done[repo["full_name"]] = {}
    if not opts.github_keep_clones:
        shutil.rmtree(clones, ignore_errors=True)
    hidden += len(noisy)

    ctx.db.upsert(ctx.run_id, "git_secret", {k: {} for k in secrets})
    ctx.db.upsert(ctx.run_id, "bucket", {k: {} for k in buckets})
    if done:
        ctx.db.upsert(ctx.run_id, "github_scanned", done)
    baseline = not ctx.db.mark_done(ctx.run_id, "github")
    if baseline:
        ctx.baseline.update({"repo", "git_secret", "bucket"})
    verified = sum(1 for v in secrets.values() if v.get("verified"))
    ctx.git = {
        "repos": len(inventory), "scanned": len(done), "candidates": len(candidates),
        "secrets": [secrets[k] for k in sorted(secrets, key=lambda k: (not secrets[k].get("verified"), k))],
        "buckets": [{"name": n, **b} for n, b in sorted(buckets.items())],
        "urls": [{"url": u, **i} for u, i in sorted(git_urls.items())],
        "verified": verified,
        "hidden": hidden,
        "noise": noisy,
    }
    detail = (f"{len(inventory)} repos, scanned {len(done)}: {len(secrets)} possible secrets "
              f"({verified} verified), {len(buckets)} buckets, {len(git_urls)} in-scope URLs")
    if hidden:
        detail += f", {hidden} likely false positives hidden"
    if over:
        detail += f", {over} repos over --github-repos left for the next run"
    if errors:
        detail += f"; {errors[0]}"
    ctx.record("github", "ok", detail)
