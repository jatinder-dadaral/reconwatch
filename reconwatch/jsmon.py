"""JavaScript monitoring: fetch the script files the crawler saw, remember a
hash of each, and pull endpoints and likely secrets out of them.

Front-end bundles are where new API routes show up first, so the diff reports
endpoints that were not in any script before and files whose content changed.
The files are fetched with httpx, which keeps the header and rate limit in
force; everything read from them is treated as hostile text.
"""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from .active import STATIC_EXT
from .context import Ctx, read_jsonl, write_lines

MAX_BODY = 5_000_000
MAX_ENDPOINTS_PER_FILE = 300

# A quoted absolute URL, or a quoted path starting with "/".
ENDPOINT = re.compile(r"""["'`]((?:https?://[^"'`\s<>\\]{4,300})|(?:/[A-Za-z0-9_\-./{}:@~%]{2,200}(?:\?[^"'`\s<>\\]{0,200})?))["'`]""")
JUNK_EXT = STATIC_EXT + ("js", "mjs", "map", "json", "html", "htm", "vue", "ts", "tsx", "jsx", "scss", "less", "md",
                         "txt", "xml")

# High-confidence token formats only: a generic "password = ..." rule buries
# the real hits in noise.
SECRETS = [
    ("AWS access key", re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")),
    ("Google API key", re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b")),
    ("GitHub token", re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})\b")),
    ("Slack token", re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b")),
    ("Slack webhook", re.compile(r"(https://hooks\.slack\.com/services/T[0-9A-Za-z_]+/B[0-9A-Za-z_]+/[0-9A-Za-z_]+)")),
    ("Stripe live key", re.compile(r"\b((?:sk|rk)_live_[0-9A-Za-z]{20,})\b")),
    ("SendGrid key", re.compile(r"\b(SG\.[0-9A-Za-z_\-]{20,}\.[0-9A-Za-z_\-]{40,})\b")),
    ("private key", re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY)")),
    ("JSON web token", re.compile(r"\b(eyJ[0-9A-Za-z_\-]{10,}\.eyJ[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]{10,})\b")),
]


def js_key(url: str) -> str:
    """The file's identity: its URL without the query (`?v=123` is a cache buster)."""
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc.lower()}{parts.path}"


def redact(value: str) -> str:
    """Enough of a secret to find it in the file, not enough to use it. The
    report and the webhook alert are not the place to keep live credentials."""
    return value if len(value) <= 12 else f"{value[:6]}...{value[-4:]} ({len(value)} chars)"


def response_body(raw: str) -> str:
    """The body from a file httpx stored: request, blank line, response
    headers, blank line, body, then the URL on a last line."""
    start = raw.find("\nHTTP/")
    if start != -1:
        raw = raw[start + 1:]
    for sep in ("\r\n\r\n", "\n\n"):
        head, found, body = raw.partition(sep)
        if found:
            raw = body
            break
    body, _, last = raw.rstrip().rpartition("\n")
    return body.rstrip() if last.startswith(("http://", "https://")) else raw


def find_endpoints(body: str, scope) -> list[str]:
    """Paths and in-scope URLs quoted in a script, values of parameters removed."""
    out: dict[str, None] = {}
    for m in ENDPOINT.finditer(body):
        raw = m.group(1)
        path, _, query = raw.partition("?")
        if raw.startswith("http"):
            if not scope.allows(raw):
                continue        # third-party URLs are not the target's surface
        elif path.startswith("//") or not re.search(r"[A-Za-z]{2}", path):
            continue
        last = path.rsplit("/", 1)[-1]
        if "." in last and last.rsplit(".", 1)[-1].lower() in JUNK_EXT:
            continue        # an asset, not an endpoint
        params = sorted({k for k, _ in parse_qsl(query, keep_blank_values=True)})
        out.setdefault(path + ("?" + "&".join(f"{p}=" for p in params) if params else ""))
        if len(out) >= MAX_ENDPOINTS_PER_FILE:
            break
    return list(out)


def find_secrets(body: str) -> list[tuple[str, str]]:
    out: dict[tuple[str, str], None] = {}
    for label, pattern in SECRETS:
        for m in pattern.finditer(body):
            out.setdefault((label, redact(m.group(1))))
    return list(out)


def js_stage(ctx: Ctx) -> None:
    if not ctx.js_urls:
        if "js" in ctx.enabled:
            ctx.record("js", "skipped", "the crawl found no JavaScript files")
        return
    binary = ctx.tool("js", "httpx")
    if not binary:
        return
    opts = ctx.opts
    files: dict[str, str] = {}
    for url in ctx.js_urls:
        files.setdefault(js_key(url), url)
    # Capped like the other stages: files never fetched first, then oldest first.
    seen = ctx.db.last_runs("js", ctx.run_id)
    order = sorted(files, key=lambda k: seen.get(k, 0))
    over = max(0, len(order) - opts.js_max)
    urls = [files[k] for k in order[: opts.js_max]]
    out, store = ctx.outdir / "js.jsonl", ctx.outdir / "js_store"
    res = ctx.run([binary, "-l", str(write_lines(ctx.outdir / "js_urls.txt", urls)), "-json", "-o", str(out),
                   "-silent", "-match-code", "200", "-hash", "sha256", "-store-response-dir", str(store),
                   "-rate-limit", str(opts.rate_limit), "-threads", str(opts.threads), "-timeout", "15",
                   "-retries", "1", *ctx.headers("-H")], timeout=3600)
    hashes: dict[str, dict] = {}
    endpoints: dict[str, dict] = {}
    secrets: dict[str, dict] = {}
    for rec in read_jsonl(out):
        url = str(rec.get("url") or "")
        stored = Path(str(rec.get("stored_response_path") or ""))
        digest = rec.get("hash", {}).get("body_sha256") if isinstance(rec.get("hash"), dict) else None
        # Only files inside our own store are read, whatever the tool printed.
        if not digest or not ctx.scope.allows(url) or store.resolve() not in stored.resolve().parents:
            continue
        key = js_key(url)
        try:
            with open(stored, errors="replace") as fh:
                body = response_body(fh.read(MAX_BODY))
        except OSError:
            continue
        hashes[key] = {"sha256": str(digest), "size": len(body)}
        host = urlsplit(key).netloc
        for ep in find_endpoints(body, ctx.scope):
            endpoints.setdefault(ep if ep.startswith("http") else f"{host}{ep}", {"file": key})
        for label, shown in find_secrets(body):
            secrets.setdefault(f"{label} {shown} in {key}", {"type": label, "value": shown, "file": key})
    ctx.db.upsert(ctx.run_id, "js", hashes, track=("sha256",))
    ctx.db.upsert(ctx.run_id, "js_endpoint", endpoints)
    ctx.db.upsert(ctx.run_id, "secret", secrets)
    # Without an earlier completed pass there is nothing to compare with, and
    # every endpoint would be reported as new.
    baseline = not ctx.db.mark_done(ctx.run_id, "js") if res.status == "ok" else not seen
    ctx.js = {"files": len(hashes), "endpoints": sorted(endpoints), "baseline": baseline,
              "secrets": [secrets[k] for k in sorted(secrets)]}
    detail = f"{len(hashes)} of {len(urls)} files read, {len(endpoints)} endpoints, {len(secrets)} possible secrets"
    if over:
        detail += f", {over} files over --js-max left for the next run"
    ctx.record("js", res.status, detail, res.seconds)
