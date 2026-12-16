# reconwatch

Automated recon and attack-surface monitoring for bug bounty and VAPT work.

Give it a domain, an IP address, a CIDR, or a file with a mix of them. It runs
the standard recon tools in the right order, keeps every asset it has ever seen
in a small SQLite database, and on each later run tells you **what changed**:
new subdomains, ports, web services, endpoints and parameters; names that started or
stopped resolving or whose CNAME moved; services whose status, title or
technology changed; JavaScript files with new content; and what went away.
New and changed assets are the least tested ones, so that is where the bugs are.

```
 domain / IP / list
        │
        ▼
 whois ─► subfinder ┐
          assetfinder├─► scope ─► alterx + puredns ─► dnsx ─► tlsx ─► naabu ─► nmap ─► httpx ──────┐
          crt.sh     │   filter    (permutations)    resolve  names   open     services  probe,     │
          amass     ─┘                                        on certs ports             screenshots│
                                                                                                    ▼
   report.html ◄─ diff ◄─ nuclei ◄─ arjun ◄─ ffuf ◄─ liveness ◄─ JavaScript ◄─ gau, katana ◄─ whatweb
   report.md      SQLite  checks    hidden   paths   of each     endpoints,    URLs + tagging   tech
   summary.json           takeovers params           endpoint    secrets
   webhook
```

Pure Python standard library. No `pip install` needed.

![Example report: overview](docs/report.png)

![Example report: findings](docs/report-findings.png)

The report above is from the built-in lab; the full files are in [`examples/`](examples/).

> **Only scan what you are authorised to test:** your own lab, or the published
> scope of a bug bounty / VDP programme. The `passive` profile sends nothing to
> the target; everything else does.

## Install

```bash
git clone https://github.com/jatinder-dadaral/reconwatch && cd reconwatch   # wherever you keep it
./install.sh            # the reconwatch command and every missing tool (asks for sudo)
reconwatch --doctor
```

`install.sh` installs the tools with `apt` where the distribution packages them
(Kali packages most). The few without a package (gau, alterx, puredns, tlsx,
and on other distributions whatever apt lacks) are built with Go in a temporary
folder and copied to `/usr/local/bin`, next to the `reconwatch` command. Nothing
is installed in your home directory and no shell startup file is changed.

- `./install.sh --prefix /opt/reconwatch` installs under another directory
  (`/opt/reconwatch/bin`); put that on your PATH or call the command by its
  full path. `--no-apt` prints the apt command instead of running it.
- sudo is used only for apt and when the install directory is not writable.

- The command runs the code in this folder, so `git pull` updates it. Run
  `./install.sh --command` again only if you move the folder.
- Runs are saved in this folder's `data/` directory wherever you start the
  command, so later runs still compare against earlier ones. Use `-o DIR` or
  set `RECONWATCH_DATA` to keep them somewhere else.
- File options such as `--scope scope.txt` are relative to the directory you
  are in.
- `./install.sh --command` installs only the command; `./install.sh --uninstall`
  removes it and the tools built here (apt packages stay). `python3 -m reconwatch`
  from this folder keeps working without any install.
- Upgrading from a version that installed into `~/.local/bin` and `~/go/bin`:
  run `./install.sh` once. It removes the old command and its PATH lines; the
  old copies in `~/go/bin` can then be deleted.

A missing tool never stops a run: its stage is skipped and the report says so.

subfinder finds far more with API keys. `--doctor` warns when
`~/.config/subfinder/provider-config.yaml` has none; the free tiers of GitHub,
SecurityTrails, Chaos, VirusTotal and Shodan are worth adding.

## Usage

```bash
# One domain: subdomains, DNS, ports, live hosts, tech, URLs, screenshots
reconwatch example.com

# No traffic to the target at all (whois, passive sources, DNS, archives)
reconwatch example.com -p passive

# Everything, including amass, permutation brute force, ffuf and nuclei
reconwatch example.com -p full

# An IP, a network, a service on a specific port, or a mix
reconwatch 203.0.113.10
reconwatch 203.0.113.0/28 app.example.com 198.51.100.7:8443

# A list of targets, kept under one workspace name
reconwatch -l targets.txt -n acme

# A bug bounty programme: its scope rules, its required header, gentle rate
reconwatch example.com --scope scope.txt -H 'X-Bug-Bounty: yourname' --rate-limit 10

# Draft that scope file from a public HackerOne or Bugcrowd programme
reconwatch --import-scope hackerone:HANDLE

# Pick stages yourself
reconwatch example.com --skip whatweb,screenshots
reconwatch example.com --only subfinder,dnsx,httpx
```

Run the same command again later and the report opens with "New since last
run" (see [What a later run reports](#what-a-later-run-reports)). For daily monitoring, add a cron entry and a webhook (Discord, Slack, Telegram or ntfy):

```cron
0 6 * * * /usr/local/bin/reconwatch -c /path/to/acme.toml >> $HOME/reconwatch-cron.log 2>&1
```

Cron has a short PATH, so give the command's full path as above; the command
itself then finds the tools installed next to it.

`acme.toml` holds the targets, scope, header and webhook for that programme
(see [Running it unattended](#running-it-unattended)).

Press Ctrl-C during a run to stop the current tool; the report is still written
from whatever was collected.

### Profiles

| Profile | Stages | Traffic to the target |
| --- | --- | --- |
| `passive` | whois, subfinder, assetfinder, crt.sh, dnsx, gau | none (DNS lookups only) |
| `default` | passive + tlsx, naabu, nmap, httpx, screenshots, whatweb, katana, js, urlcheck | yes |
| `full` | default + amass, alterx/puredns, ffuf, arjun, nuclei | yes, noisy |

### What each tool does here

| Stage | Tool | Job |
| --- | --- | --- |
| Ownership | whois | Registrar, organisation, name servers; for IPs the network range and owner |
| Networks | Team Cymru, RADB (built in) | Which autonomous systems the target's addresses sit in and, for a small one, what else it announces. Leads to ask the programme about: nothing in them is scanned or added to the scope |
| Subdomains | subfinder, assetfinder, crt.sh, amass | Passive sources, run in parallel and merged; the report shows which source found each name. amass is slow for what it adds, so it runs in `full` only |
| Permutations | alterx + puredns | Generate likely names from known ones (`api` → `api-dev`, `staging-api`) and resolve them in bulk. puredns (which drives massdns) detects wildcard zones at any depth and drops their answers |
| Resolution | dnsx | A and CNAME records, CDN detection; a CNAME that does not resolve is flagged as a takeover candidate. Names that only match wildcard DNS are flagged and not probed unless two sources agree on them |
| Certificates | tlsx | Reads the certificate each resolving host serves and adds the in-scope names on it. They are resolved before the port scan, so a host known only from a certificate is covered in the same run |
| Ports | naabu, then nmap | naabu checks nmap's top ports on non-CDN IPs (up to `--max-ips` per run); nmap then runs service detection only on the ports found open. Without naabu, nmap does both, slower |
| Web probing | httpx | Finds what answers and records status, title, server and technologies. Web ports nmap found (8080, 8443, ...) are probed too |
| Screenshots | httpx + Chromium | The same httpx pass renders each live page, so screenshots obey `-H` and `--rate-limit`; a thumbnail goes in the HTML report |
| Fingerprinting | whatweb | Technology and version detail (stealth level 1, one request per host) |
| URLs | gau, katana | Archived URLs (Wayback Machine, Common Crawl, OTX, urlscan) plus a live crawl with JavaScript parsing |
| JavaScript | httpx | Fetches the script files the crawl saw (up to `--js-max` per run), keeps a hash of each, and extracts endpoints and likely secrets. Secrets are shown shortened, never in full |
| Endpoint liveness | httpx | Asks each tagged endpoint whether it still exists (up to `--url-probe-max` per run) and shows the status in the report; gone ones sink to the bottom. Only the endpoint's shape is requested (parameter names, empty values), never an archived URL with its old values, and only on hosts that are live in this run |
| Content discovery | ffuf | Common paths on up to `--ffuf-hosts` services per run, with auto-calibration |
| Parameters | arjun | Looks for parameters the best live endpoints accept although no collected URL uses them (up to `--arjun-urls` endpoints per run, rotating) |
| Vulnerability checks | nuclei | Known exposures and misconfigurations on live services; `dos`, `intrusive` and `fuzz` templates excluded, out-of-band checks off. Templates are updated before each scan (`--no-template-update` to skip) |
| Takeovers | nuclei | The takeover templates run against every name that has a CNAME, including ones that no longer resolve and so have no live URL |
| GitHub OSINT | git, trufflehog, gitleaks | Scans the programme's own public GitHub repositories (named with `--github ORG`) for leaked secrets, cloud storage buckets and in-scope hostnames. Never touches the target. See below |

URLs are reduced to endpoints (`?id=1` and `?id=2` are one endpoint) and tagged
by parameter and path names: `idor`, `sqli`, `lfi`, `redirect/ssrf`, `rce`,
`sensitive-file`, `api`, `admin`, `auth`, `upload`. The report lists them best
lead first (`rce` and `sensitive-file` at the top, `auth` at the bottom). Tags
are leads for manual testing in Burp, not findings.

### What a later run reports

| Change | How it is detected |
| --- | --- |
| New subdomain, port, web service, tagged URL, hidden parameter, ffuf path, nuclei finding | First seen in this run |
| New network | The target's addresses appear in an autonomous system they were not in before |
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

### The report

`report.html` is one self-contained file with no external scripts or fonts, so
it works offline. It opens on an **Overview** and shows one section at a time;
the sidebar (a tab strip on narrow screens) lists each section with its count
and a green **+N** for what is new since the last run. Sections with nothing in
them are left out.

| Section | What it holds |
|---|---|
| Overview | totals (each links to its section), what is new since the last run, findings by severity, the top items worth a manual look, stages that did not finish |
| Findings | nuclei findings |
| Leads | "Worth a manual look" (with reviewed items collapsed), interesting endpoints, hidden parameters, fuzzed paths |
| By host | one collapsible card per host with its addresses, screenshot, services, ports, findings, leads, endpoints, parameters and paths. Hosts with open findings come first |
| Web | live web services, with the screenshot gallery above them |
| Ports, JavaScript, GitHub | open ports, JavaScript secrets and endpoints, GitHub OSINT |
| Infrastructure | networks, whois, reverse DNS, all subdomains |
| History | what each run reported, recent events, stage timings |

- Each section has its own address (`report.html#web`), so the back button,
  reloads and bookmarks land where you were.
- The **search box** at the top filters every section at once. The sidebar
  counts change to the number of matches, and if the section you are on has
  none, the report jumps to the first one that does.
- Long tables show 50 rows a page. Click a column heading to sort; longer
  tables have their own filter as well.
- **Printing** or opening the file with JavaScript off shows every section one
  after another. Light and dark mode follow the system setting.

### Triage

Once you have checked an item, mark it and it stops asking for attention:

```bash
reconwatch example.com --reviewed https://app.example.com/.env
reconwatch -n acme --reviewed dangling.example.com --reviewed 203.0.113.7:6379/tcp
reconwatch -n acme --unreviewed dangling.example.com
```

Give the item as the report shows it (the Item or "Matched at" column). It
covers the "Worth a manual look" entries and nuclei findings on that item.
Reviewed items move to a collapsed list from the next run on. An entry whose
reason changes (a 403 that becomes a 500) counts as a new item and comes back.

### Exports

Each run writes `export/` next to the report:

- `burp_scope.json`: the scope for Burp Suite (Target > Scope > Load), with
  includes and exclusions.
- `hosts.csv`, `services.csv`, `ports.csv`, `endpoints.csv`, `findings.csv`.
  Cells that would be read as a formula are defused, since titles and banners
  come from the target.

### Alerts

`--webhook` (or `RECONWATCH_WEBHOOK`) takes any of:

| Target | URL |
| --- | --- |
| Discord, Slack | the webhook URL |
| Telegram | `https://api.telegram.org/bot<TOKEN>/sendMessage?chat_id=<ID>` |
| ntfy | `https://ntfy.sh/<topic>`, or `ntfy+https://your.server/<topic>` for a self-hosted one |

The message leads with new nuclei findings, worst severity first. A run that
is interrupted or has a failing stage sends an alert too, so a broken cron job
does not look like a quiet day.

### Running it unattended

**One file per programme.** `-c FILE` reads options from a TOML file: the long
option names plus `targets`. The command line wins over the file, and paths in
the file are relative to it. [`reconwatch.example.toml`](reconwatch.example.toml)
is a starting point. It needs Python 3.11 or newer; everything else runs on 3.10.

```toml
targets = ["example.com"]
scope = "scope.txt"
authorized = true
profile = "full"
header = ["X-Bug-Bounty: your-handle"]
nuclei-full-every = 7
keep = 14
webhook = "https://discord.com/api/webhooks/..."
```

The webhook URL works like a password: `chmod 600` the file and keep it out of git.

**No overlapping runs.** A run locks its workspace. If the previous run is
still going when cron starts the next, the new one prints a line and exits with
code 75 instead of mixing two runs in one database. The lock belongs to the
process, so a run that crashed or was killed never blocks the next.

**Retention.** `--keep N` deletes the run folders older than the newest N once
a run has finished. The database is untouched, so "new since last run", first
seen dates and the history keep working; only the old raw output and reports go.

**Resume.** `--resume` continues the last run if it was stopped with Ctrl-C or
killed (power loss, reboot): same folder, same run number. Each tool command
that had finished is skipped and its output read again, as long as its
arguments and input files are unchanged; the rest runs. If the last run had
finished, a new one starts as usual.

**nuclei cadence.** nuclei is the slowest stage by far. With
`--nuclei-full-every 7` it scans every live service once a week, and on the
runs in between only the services that are new or changed in that run. Findings
from the last scans stay in the report for services that are still up, and the
takeover check on CNAMEs still runs every time.

### New assets first

The port scan, ffuf, arjun, the JavaScript fetch and the liveness check are
capped per run (`--max-ips`, `--ffuf-hosts`, `--arjun-urls`, `--js-max`,
`--url-probe-max`). When there is
more than the cap, what has never been scanned or fuzzed goes first, newest
asset first, and the rest follows oldest first. A new host is therefore always
covered in the run that finds it, and repeated runs rotate through everything
else instead of hitting the same hosts each time. A web service on an unusual
port stays monitored after nmap moves on: ports found earlier are probed again.

### Scope

By default the scope is each domain you give with its subdomains, and each IP
you give. Use `-x` for quick exclusions or `--scope FILE` for a programme's
rules (see `scope.example.txt`). Out-of-scope names found by the passive
sources are dropped before any active tool runs. Exclusions win, except that
a host listed by its exact name beats a wildcard exclusion, so a programme that
lists `www.example.com` and excludes `*.example.com` keeps `www.example.com` in
scope. An exact exclusion (`!www.example.com`) still wins over everything.

`--import-scope hackerone:HANDLE` (or `bugcrowd:HANDLE`, the last part of the
programme's URL) writes `scope-HANDLE.txt` from the public
[bounty-targets-data](https://github.com/arkadiyt/bounty-targets-data) list. No
account is needed, and the whole list is downloaded and searched locally, so
the programme you look up is not sent anywhere. Treat the file as a draft and
read it against the programme page: wildcards, hosts, addresses and networks
become rules, out-of-scope entries become exclusions, and everything else
(apps, free text, a single path on a host) is kept as a comment rather than
guessed at. If the file already exists it is left alone, the differences are
printed, and the fresh copy is written next to it as `.new`: a quick way to
see that a programme added scope. Private programmes are not in the public
list.

### GitHub OSINT

Programmes leak their own secrets on GitHub: an API key committed to a public
repo, an internal hostname in a config file, an S3 bucket in a deploy script.
Point reconwatch at the organisation's public account and it finds them so they
can be rotated and reported.

```
reconwatch example.com --scope scope-example.txt --github example-inc --github example-labs
```

It lists the org's public repositories through the GitHub API, clones the
non-fork, non-archived ones (newest first, up to `--github-repos` per run,
rotating through the rest on later runs), and scans each with
[trufflehog](https://github.com/trufflesecurity/trufflehog) if installed, else
[gitleaks](https://github.com/gitleaks/gitleaks), plus a built-in sweep for
cloud storage buckets (S3, GCS, Azure, DigitalOcean) and hostnames. Hostnames
that fall inside your scope are added to the run and resolved like any other
discovery; out-of-scope ones are dropped. Verified live secrets are flagged for
manual follow-up in the report.

Because it never touches a target, it can also run on its own, with no domain
at all — handy when you just want to sweep an organisation's repositories for
leaks:

```
reconwatch --only github --github example-inc --github-repos 30
```

The workspace is then named after the first org. Secrets and buckets are
reported in full; hostname and URL harvesting needs a scope, so pass `--scope`
if you also want in-scope hosts pulled out of the code.

This stage never sends a request to the target — only to GitHub — so it runs
without the authorisation prompt. Secrets are always shown shortened
(`first6…last4`), never written in full to the report, JSON or webhook.
trufflehog checks each candidate against its service and marks the live ones
as verified. Set `GITHUB_TOKEN` in the environment to raise GitHub's API rate
limit from 60 to 5000 requests an hour; the token is passed only through the
inherited environment, never on a command line that gets logged.
`--github-depth 0` clones full history to catch secrets in deleted commits
(slower).

Each clone is deleted as soon as its repository is scanned, together with the
scanner's raw output, which holds every secret in full. Only a small redacted
result per repository stays in the run folder, and `--resume` reads that
instead of cloning finished repositories again. `--github-keep-clones` keeps
everything for a manual look.

Every scanner flags things that only look like secrets: integrity hashes in
`yarn.lock` and other lockfiles, drawing data in SVG images, and documentation
keys such as `AKIAIOSFODNN7EXAMPLE`. Unless verified live, these are left out
of the report and counted as likely false positives. The scanners' ones are
listed under `github.noise` in `summary.json` so you can check them. Bucket
"names" that are ordinary words, dates or placeholders (`doc`, `2006-03-01`,
`my-bucket`) are dropped too.

### Main options

| Option | Default | Purpose |
| --- | --- | --- |
| `-l FILE` | | Targets from a file, one per line |
| `-c FILE` | | Options for one programme from a TOML file |
| `-n NAME` | first target | Workspace name; runs with the same name are compared |
| `-p PROFILE` | `default` | `passive`, `default` or `full` |
| `--skip`, `--only` | | Choose stages by name |
| `--scope FILE`, `-x PATTERN` | | Scope rules and exclusions |
| `--import-scope PLATFORM:HANDLE` | | Write a draft scope file from a public programme and exit |
| `-y` | | Confirm authorisation without the prompt (needed in cron) |
| `-H 'Name: value'` | | Header sent by httpx (screenshots, JavaScript and liveness included), whatweb, katana, ffuf, arjun and nuclei |
| `--rate-limit N` | 50 | Requests per second for httpx, katana, ffuf, arjun and nuclei |
| `--top-ports N`, `--max-ips N` | 1000, 100 | Port scan breadth |
| `--port-rate N`, `--exclude-ports LIST` | 1000, none | naabu packets per second; ports never to scan |
| `--resolvers FILE` | system resolver | IPv4 DNS resolvers for dnsx and puredns |
| `--url-probe-max N`, `--arjun-urls N` | 500, 10 | Endpoints checked for liveness, and tested for hidden parameters, per run |
| `--wordlist FILE`, `--ffuf-hosts N` | common.txt, 10 | ffuf input and breadth |
| `--nuclei-severity LIST`, `--nuclei-templates PATH` | low to critical, all | nuclei selection |
| `--no-template-update` | | Scan with the installed nuclei templates as they are |
| `--nuclei-full-every DAYS` | 0 (every run) | Scan everything every DAYS days, only new or changed services in between |
| `--js-max N` | 300 | Most JavaScript files fetched per run |
| `--github ORG` | | GitHub org or user whose public repos to scan for secrets (repeatable) |
| `--github-repos N` | 20 | Most repositories cloned and scanned per run (rotating) |
| `--github-depth N` | 1 | Clone depth; `0` for full history (slower, catches secrets in deleted commits) |
| `--github-timeout MIN` | 10 | Time budget per secret scan |
| `--github-include-forks` | | Also scan forked repositories (skipped by default) |
| `--github-keep-clones` | | Keep the clones and the scanners' raw output (full secrets) instead of deleting them after each repo |
| `--webhook URL` | `$RECONWATCH_WEBHOOK` | Where to post what is new and failed runs (Discord, Slack, Telegram, ntfy) |
| `--reviewed ITEM`, `--unreviewed ITEM` | | Mark an item as checked, or undo it, and exit |
| `--keep N` | 0 (everything) | Keep the run folders of the newest N runs |
| `--resume` | | Continue the last run if it was interrupted |

`reconwatch -h` lists the rest.

## Output

```
data/<workspace>/
  recon.db                     every asset ever seen, with first and last run
  latest -> runs/<timestamp>   newest run
  runs/<timestamp>/
    report.html  report.md     the report (light and dark mode)
    export/                    burp_scope.json and CSV tables
    summary.json               everything in machine-readable form
    pipeline.log               exact commands run and each tool's stderr
    run.json  commands.jsonl   how the run ended and which commands finished (used by --resume)
    hosts_all.txt  hosts_resolved.txt  live_urls.txt  urls_all.txt
    subdomains/ whois/ urls/ ffuf/ httpx_store/ js_store/ nmap.xml httpx.jsonl nuclei.jsonl ...   raw tool output
```

## Try it on the built-in lab

```bash
./lab/start-lab.sh                                    # terminal 1: misconfigured local web server
reconwatch 127.0.0.1:8765 -y -p full       # terminal 2
```

## How it is built

| File | Responsibility |
| --- | --- |
| `reconwatch/cli.py` | Arguments and config file, authorisation prompt, workspace lock, stage order, resume, retention, webhook |
| `reconwatch/targets.py` | Parsing domains, IPs, CIDRs, URLs |
| `reconwatch/scope.py` | Include and exclude rules for names and networks |
| `reconwatch/runner.py` | Finding tools, running them without a shell, timeouts, Ctrl-C |
| `reconwatch/scopeimport.py` | Draft scope file from a public HackerOne or Bugcrowd programme |
| `reconwatch/discovery.py` | whois, subdomain sources, permutations, DNS, certificate names, networks |
| `reconwatch/active.py` | Port scan, probing and screenshots, whatweb, URL collection and tagging, liveness, ffuf, arjun, nuclei |
| `reconwatch/jsmon.py` | Fetching JavaScript, endpoint and secret extraction |
| `reconwatch/db.py` | SQLite state used for the run-to-run diff, and the event history |
| `reconwatch/report.py` | Diff, "worth a manual look" heuristics, per-host view, Markdown and HTML |
| `reconwatch/export.py` | Burp scope and CSV files |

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
  "gone" is `last_run` older than the last completed pass. An `events` table
  keeps every reported change for the history.
- **Secrets are not copied around.** A key found in a script is shown as its
  first and last characters only, in the report, the JSON and the webhook.
- **DNS results get a second opinion.** Public resolvers drop bulk queries on
  many networks, which makes live hosts look dead, so the system resolver is the
  default and unanswered names are re-checked.
- **Partial results survive.** Half-written JSON and truncated nmap XML are
  parsed as far as they go, and an interrupted run still produces a report.
- **Resume is a journal of commands, not of stages.** Every tool command that
  exits cleanly is written down with a digest of its input files. A resumed run
  walks the same stages and skips a command only if both still match, so
  anything downstream of a change is run again without special cases.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

The end-to-end tests use fake versions of every tool, so the suite needs no
network. The parsers are also tested against output the real tools wrote while
scanning the lab (`tests/fixtures/`), which is what catches a tool changing
its format. CI runs the suite on Python 3.10, 3.12 and 3.13 and lints with
[ruff](https://docs.astral.sh/ruff/) (`ruff check .`, settings in `pyproject.toml`).

## Known limits

- Screenshots need a ProjectDiscovery httpx with `-screenshot` (v1.3 or newer)
  and a local Chromium. nmap and whatweb do not follow `--rate-limit`; naabu has
  its own `--port-rate`. tlsx and naabu send no HTTP, so `-H` does not apply to them.
- CDN-fronted hosts are not port scanned, and IPv6 addresses are not scanned.
- Permutations are checked for wildcards at every depth by puredns. For names
  from the passive sources the check is on the root domain only, so one under a
  deeper wildcard (`*.dev.example.com`) is treated as a normal host.
- Without root, naabu uses a full TCP connect per port instead of a SYN scan:
  the results are the same, the scan is a little slower and more visible.
- The liveness status is that of the endpoint with empty parameter values, so a
  400 or a redirect to a login page still means "it exists". A host that
  answers 200 to any path is marked, since its 200s prove nothing.
- arjun compares responses to spot a parameter that changes them; it misses
  parameters that only matter with a valid value, and it only tries GET.
- The networks table comes from public routing data. An address inside a
  listed prefix may belong to another customer of the same provider.
- nuclei matches are template hits, not confirmed bugs. Verify by hand before
  reporting anything.
- JavaScript analysis is pattern matching on well-known token formats and
  quoted paths. It does not unpack source maps or follow dynamic imports, and
  a bundle whose file name changes on every deploy shows up through its new
  endpoints, not as a "changed file".
- `--keep` deletes whole run folders, old reports and screenshots included.
  `--resume` only continues the newest run, and with different options it
  simply runs more of the tools again. Between full nuclei scans a finding that
  was fixed stays listed until the next full scan.
- The report is a static file: sorting and filtering work in the page, but
  marking something as reviewed is a command, and shows from the next run.
  History starts with the first run made by a version that records events.
- Disappeared subdomains are reported when they stop resolving, not when a
  passive source stops listing them. ffuf paths that go away are not reported.
- ffuf, arjun and the port scan are capped (`--ffuf-hosts`, `--arjun-urls`, `--max-ips`) to keep runs polite;
  with more assets than the cap, full coverage takes several runs.

## Legal

This tool is for authorised security testing only. You are responsible for
having permission for every target you point it at and for following the
programme's rules on rate limits and scope.

## Licence

MIT. See [LICENSE](LICENSE).
