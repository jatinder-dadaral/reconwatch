# reconwatch

Automated recon and attack-surface monitoring for bug bounty and VAPT work.

Give it a domain, an IP address, a CIDR, or a file with a mix of them. It runs
the standard recon tools in the right order, keeps every asset it has ever seen
in a small SQLite database, and on each later run tells you **what changed**:
new subdomains, ports, web services and endpoints; names that started or
stopped resolving or whose CNAME moved; services whose status, title or
technology changed; JavaScript files with new content; and what went away.
New and changed assets are the least tested ones, so that is where the bugs are.

```
 domain / IP / list
        │
        ▼
 whois ─► subfinder ┐
          assetfinder├─► scope ─► dnsgen + massdns ─► dnsx ─► nmap ─► httpx ─────────► whatweb
          crt.sh     │   filter    (permutations)    resolve   ports   probe, detail,    tech
          amass     ─┘                                                 screenshots        │
                                                                                          ▼
   report.html / report.md ◄─ diff ◄─ nuclei ◄─ ffuf ◄─ JavaScript ◄─ gau, katana
   summary.json, webhook     SQLite   checks    paths    endpoints,    URLs + parameter
                                      takeovers          secrets       tagging
```

Pure Python standard library. No `pip install` needed.

![Example report](docs/report.png)

The report above is from the built-in lab; the full files are in [`examples/`](examples/).

> **Only scan what you are authorised to test:** your own lab, or the published
> scope of a bug bounty / VDP programme. The `passive` profile sends nothing to
> the target; everything else does.

## Install

```bash
./install.sh            # Go tools into your home directory
./install.sh --apt      # also the packaged tools, with sudo apt
python3 -m reconwatch --doctor
```

A missing tool never stops a run: its stage is skipped and the report says so.

subfinder finds far more with API keys. `--doctor` warns when
`~/.config/subfinder/provider-config.yaml` has none; the free tiers of GitHub,
SecurityTrails, Chaos, VirusTotal and Shodan are worth adding.

Optional, to get a `reconwatch` command: `pipx install .` (or `pip install -e .` in a venv).

## Usage

```bash
# One domain: subdomains, DNS, ports, live hosts, tech, URLs, screenshots
python3 -m reconwatch example.com

# No traffic to the target at all (whois, passive sources, DNS, archives)
python3 -m reconwatch example.com -p passive

# Everything, including amass, permutation brute force, ffuf and nuclei
python3 -m reconwatch example.com -p full

# An IP, a network, a service on a specific port, or a mix
python3 -m reconwatch 203.0.113.10
python3 -m reconwatch 203.0.113.0/28 app.example.com 198.51.100.7:8443

# A list of targets, kept under one workspace name
python3 -m reconwatch -l targets.txt -n acme

# A bug bounty programme: its scope rules, its required header, gentle rate
python3 -m reconwatch example.com --scope scope.txt -H 'X-Bug-Bounty: yourname' --rate-limit 10

# Pick stages yourself
python3 -m reconwatch example.com --skip whatweb,screenshots
python3 -m reconwatch example.com --only subfinder,dnsx,httpx
```

Run the same command again later and the report opens with "New since last
run" (see [What a later run reports](#what-a-later-run-reports)). For daily monitoring, add a cron entry and a Discord or Slack webhook:

```cron
0 6 * * * cd /path/to/reconwatch && RECONWATCH_WEBHOOK=https://discord.com/api/webhooks/... python3 -m reconwatch example.com -y --scope scope.txt >> cron.log 2>&1
```

Press Ctrl-C during a run to stop the current tool; the report is still written
from whatever was collected.

### Profiles

| Profile | Stages | Traffic to the target |
| --- | --- | --- |
| `passive` | whois, subfinder, assetfinder, crt.sh, dnsx, gau | none (DNS lookups only) |
| `default` | passive + nmap, httpx, screenshots, whatweb, katana, js | yes |
| `full` | default + amass, dnsgen/massdns, ffuf, nuclei | yes, noisy |

### What each tool does here

| Stage | Tool | Job |
| --- | --- | --- |
| Ownership | whois | Registrar, organisation, name servers; for IPs the network range and owner |
| Subdomains | subfinder, assetfinder, crt.sh, amass | Passive sources, run in parallel and merged; the report shows which source found each name. amass is slow for what it adds, so it runs in `full` only |
| Permutations | dnsgen + massdns | Generate likely names from known ones (`api` → `api-dev`, `staging-api`) and resolve them in bulk; wildcard answers are filtered out |
| Resolution | dnsx | A and CNAME records, CDN detection; a CNAME that does not resolve is flagged as a takeover candidate. Names that only match wildcard DNS are flagged and not probed unless two sources agree on them |
| Ports | nmap | Top ports with service detection on non-CDN IPs, up to `--max-ips` per run |
| Web probing | httpx | Finds what answers and records status, title, server and technologies. Web ports nmap found (8080, 8443, ...) are probed too |
| Screenshots | httpx + Chromium | The same httpx pass renders each live page, so screenshots obey `-H` and `--rate-limit`; a thumbnail goes in the HTML report |
| Fingerprinting | whatweb | Technology and version detail (stealth level 1, one request per host) |
| URLs | gau, katana | Archived URLs (Wayback Machine, Common Crawl, OTX, urlscan) plus a live crawl with JavaScript parsing |
| JavaScript | httpx | Fetches the script files the crawl saw (up to `--js-max` per run), keeps a hash of each, and extracts endpoints and likely secrets. Secrets are shown shortened, never in full |
| Content discovery | ffuf | Common paths on up to `--ffuf-hosts` services per run, with auto-calibration |
| Vulnerability checks | nuclei | Known exposures and misconfigurations on live services; `dos`, `intrusive` and `fuzz` templates excluded, out-of-band checks off. Templates are updated before each scan (`--no-template-update` to skip) |
| Takeovers | nuclei | The takeover templates run against every name that has a CNAME, including ones that no longer resolve and so have no live URL |

URLs are reduced to endpoints (`?id=1` and `?id=2` are one endpoint) and tagged
by parameter and path names: `idor`, `sqli`, `lfi`, `redirect/ssrf`, `rce`,
`sensitive-file`, `api`, `admin`, `auth`, `upload`. The report lists them best
lead first (`rce` and `sensitive-file` at the top, `auth` at the bottom). Tags
are leads for manual testing in Burp, not findings.

### What a later run reports

| Change | How it is detected |
| --- | --- |
| New subdomain, port, web service, tagged URL, ffuf path, nuclei finding | First seen in this run |
| New endpoint in JavaScript, new possible secret | First seen in any fetched script |
| New item worth a manual look | A takeover candidate, risky port or exposed file that was not flagged before |
| DNS change | A known name starts or stops resolving, or its CNAME points somewhere else |
| Changed web service | Status, title, server header or detected technologies differ |
| Changed JavaScript file | Same URL, different content hash |
| Port no longer open | It was open at the last completed scan of that address and is not now |
| Web service no longer answering | It answered in the last completed probe and does not now |

A stage that was skipped, interrupted or timed out never produces "gone"
entries: only a completed pass can show that something is missing. The same
list goes to the webhook.

### New assets first

nmap, ffuf and the JavaScript fetch are capped per run (`--max-ips`,
`--ffuf-hosts`, `--js-max`). When there is
more than the cap, what has never been scanned or fuzzed goes first, newest
asset first, and the rest follows oldest first. A new host is therefore always
covered in the run that finds it, and repeated runs rotate through everything
else instead of hitting the same hosts each time. A web service on an unusual
port stays monitored after nmap moves on: ports found earlier are probed again.

### Scope

By default the scope is each domain you give with its subdomains, and each IP
you give. Use `-x` for quick exclusions or `--scope FILE` for a programme's
rules (see `scope.example.txt`). Out-of-scope names found by the passive
sources are dropped before any active tool runs, and exclusions always win.

### Main options

| Option | Default | Purpose |
| --- | --- | --- |
| `-l FILE` | | Targets from a file, one per line |
| `-n NAME` | first target | Workspace name; runs with the same name are compared |
| `-p PROFILE` | `default` | `passive`, `default` or `full` |
| `--skip`, `--only` | | Choose stages by name |
| `--scope FILE`, `-x PATTERN` | | Scope rules and exclusions |
| `-y` | | Confirm authorisation without the prompt (needed in cron) |
| `-H 'Name: value'` | | Header sent by httpx (screenshots included), whatweb, katana, ffuf and nuclei |
| `--rate-limit N` | 50 | Requests per second for httpx, katana, ffuf and nuclei |
| `--top-ports N`, `--max-ips N` | 1000, 50 | nmap breadth |
| `--resolvers FILE` | system resolver | DNS resolvers for dnsx and massdns |
| `--wordlist FILE`, `--ffuf-hosts N` | common.txt, 10 | ffuf input and breadth |
| `--nuclei-severity LIST`, `--nuclei-templates PATH` | low to critical, all | nuclei selection |
| `--no-template-update` | | Scan with the installed nuclei templates as they are |
| `--js-max N` | 300 | Most JavaScript files fetched per run |
| `--webhook URL` | `$RECONWATCH_WEBHOOK` | Where to post what is new |

`python3 -m reconwatch -h` lists the rest.

## Output

```
data/<workspace>/
  recon.db                     every asset ever seen, with first and last run
  latest -> runs/<timestamp>   newest run
  runs/<timestamp>/
    report.html  report.md     the report (light and dark mode)
    summary.json               everything in machine-readable form
    pipeline.log               exact commands run and each tool's stderr
    hosts_all.txt  hosts_resolved.txt  live_urls.txt  urls_all.txt
    subdomains/ whois/ urls/ ffuf/ httpx_store/ js_store/ nmap.xml httpx.jsonl nuclei.jsonl ...   raw tool output
```

## Try it on the built-in lab

```bash
./lab/start-lab.sh                                    # terminal 1: misconfigured local web server
python3 -m reconwatch 127.0.0.1:8765 -y -p full       # terminal 2
```

## How it is built

| File | Responsibility |
| --- | --- |
| `reconwatch/cli.py` | Arguments, authorisation prompt, stage order, webhook |
| `reconwatch/targets.py` | Parsing domains, IPs, CIDRs, URLs |
| `reconwatch/scope.py` | Include and exclude rules for names and networks |
| `reconwatch/runner.py` | Finding tools, running them without a shell, timeouts, Ctrl-C |
| `reconwatch/discovery.py` | whois, subdomain sources, permutations, DNS |
| `reconwatch/active.py` | nmap, probing and screenshots, whatweb, URL collection and tagging, ffuf, nuclei |
| `reconwatch/jsmon.py` | Fetching JavaScript, endpoint and secret extraction |
| `reconwatch/db.py` | SQLite state used for the run-to-run diff |
| `reconwatch/report.py` | Diff, "worth a manual look" heuristics, Markdown and HTML |

Design decisions worth being able to explain:

- **Scope is enforced before every active stage.** Passive sources return
  names on other domains; they never reach nmap or httpx. Redirect targets are
  shown but never scanned, and the crawler is pinned to the hosts it was given.
- **No shell.** Tools are started with an argument list and targets are
  validated, so a crafted hostname cannot inject commands or options.
- **The report treats scan data as hostile.** Titles, banners and URLs come
  from the target. Everything is HTML-escaped and only `http(s)` URLs become
  links, otherwise a target with a `<script>` title would get XSS in your report.
- **State makes it a monitor, not a scanner.** One generic `assets` table with
  `first_run` and `last_run`; "new" is simply `first_run = this run`, and
  "gone" is `last_run` older than the last completed pass.
- **Secrets are not copied around.** A key found in a script is shown as its
  first and last characters only, in the report, the JSON and the webhook.
- **DNS results get a second opinion.** Public resolvers drop bulk queries on
  many networks, which makes live hosts look dead, so the system resolver is the
  default and unanswered names are re-checked.
- **Partial results survive.** Half-written JSON and truncated nmap XML are
  parsed as far as they go, and an interrupted run still produces a report.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

The suite uses fake versions of every tool, so it needs no network.

## Known limits

- Screenshots need a ProjectDiscovery httpx with `-screenshot` (v1.3 or newer)
  and a local Chromium. nmap and whatweb do not follow `--rate-limit`.
- CDN-fronted hosts are not port scanned, and IPv6 addresses are not scanned.
- Wildcard detection tests the root domain only; a wildcard on a deeper label
  (`*.dev.example.com`) is not recognised.
- nuclei matches are template hits, not confirmed bugs. Verify by hand before
  reporting anything.
- JavaScript analysis is pattern matching on well-known token formats and
  quoted paths. It does not unpack source maps or follow dynamic imports, and
  a bundle whose file name changes on every deploy shows up through its new
  endpoints, not as a "changed file".
- Disappeared subdomains are reported when they stop resolving, not when a
  passive source stops listing them. ffuf paths that go away are not reported.
- ffuf and nmap are capped (`--ffuf-hosts`, `--max-ips`) to keep runs polite;
  with more assets than the cap, full coverage takes several runs.

## Legal

This tool is for authorised security testing only. You are responsible for
having permission for every target you point it at and for following the
programme's rules on rate limits and scope.

## Licence

MIT. See [LICENSE](LICENSE).
