# Recon report: 127.0.0.1

Run #1 started 2026-12-16T12:38:06+05:30, took 611.0 s, profile `full`.

Targets: 127.0.0.1  
Scope: 127.0.0.1/32

**0** subdomains (0 resolve), **1** open ports, **1** live web services, **5** URLs (3 interesting endpoints), **7** fuzzed paths.

## New since last run

First run for this workspace: everything below is the baseline. Later runs list only what changed.

## Findings (nuclei)

Template matches. Confirm each one by hand before reporting it.

| Severity | Finding | Matched at | Template | Reviewed |
| --- | --- | --- | --- | --- |
| high | Codeigniter - .env File Discovery | http://127.0.0.1:8765/.env | codeigniter-env |  |
| high | Generic Env File Disclosure | http://127.0.0.1:8765/.env | generic-env |  |
| high | Laravel - Sensitive Information Disclosure | http://127.0.0.1:8765/.env | laravel-env |  |
| medium | Git Configuration - Detect | http://127.0.0.1:8765/.git/config | git-config |  |

## Worth a manual look

| Item | Why |
| --- | --- |
| http://127.0.0.1:8765 | admin interface, login page, non-production |
| http://127.0.0.1:8765/.env | sensitive-looking file answers 200: check what it exposes |
| http://127.0.0.1:8765/.git/HEAD | sensitive-looking file answers 200: check what it exposes |
| http://127.0.0.1:8765/.git/config | sensitive-looking file answers 200: check what it exposes |
| 127.0.0.1:5432/tcp | PostgreSQL port is open |

## Live web services

| URL | Status | Title | Server | Technologies | IP | CDN | First seen |
| --- | --- | --- | --- | --- | --- | --- | --- |
| http://127.0.0.1:8765 | 200 | Staging Admin Login | SimpleHTTP/0.6 Python/3.14.8 | Python:3.14.8, SimpleHTTP:0.6, HTTPServer[SimpleHTTP/0.6 Python/3.14.8], PasswordField[pass], Python[3.14.8] | 127.0.0.1 |  | 2026-12-16 |

## Open ports

| IP | Port | Service | First seen |
| --- | --- | --- | --- |
| 127.0.0.1 | 5432/tcp | postgresql PostgreSQL DB | 2026-12-16 |

## Interesting endpoints

Parameter and path names that hint at a bug class. These are leads for manual testing, not findings.

| Tags | Example URL | Status | Sources |
| --- | --- | --- | --- |
| sqli | http://127.0.0.1:8765/search?q=test | 200 | katana |
| idor, admin | http://127.0.0.1:8765/internal/admin/export?format=csv&user_id=1 | 404 | katana |
| api | http://127.0.0.1:8765/api/v1/users | 404 | katana |

## JavaScript

1 files read, 2 endpoints found in them.

Possible secrets, shown shortened. Open the file to confirm before reporting.

| Type | Value | File |
| --- | --- | --- |
| AWS access key | AKIAIO...MPLE (20 chars) | http://127.0.0.1:8765/static/app.js |

- 127.0.0.1:8765/api/v1/users
- 127.0.0.1:8765/internal/admin/export?format=&user_id=

## Hidden parameters (arjun)

Parameters these endpoints react to although no collected URL uses them.

| URL | Parameters | Hints |
| --- | --- | --- |
| http://127.0.0.1:8765/search | debug |  |

## Content discovery (ffuf)

| URL | Status | Length |
| --- | --- | --- |
| http://127.0.0.1:8765/.env | 200 | 43 |
| http://127.0.0.1:8765/.git | 301 | 0 |
| http://127.0.0.1:8765/.git/HEAD | 200 | 21 |
| http://127.0.0.1:8765/.git/config | 200 | 93 |
| http://127.0.0.1:8765/index.html | 200 | 221 |
| http://127.0.0.1:8765/search | 200 | 61 |
| http://127.0.0.1:8765/static | 301 | 0 |

## Whois

**127.0.0.1**

- org: Internet Assigned Numbers Authority
- country: US
- netrange: 127.0.0.0 - 127.255.255.255
- cidr: 127.0.0.0/8
- netname: SPECIAL-IPV4-LOOPBACK-IANA-RESERVED
- emails: abuse@iana.org

## Stages

| Tool | Status | Detail | Seconds |
| --- | --- | --- | --- |
| whois | ok | 1 of 1 lookups returned data | 0.6 |
| subfinder | skipped | no domain targets | 0.0 |
| assetfinder | skipped | no domain targets | 0.0 |
| amass | skipped | no domain targets | 0.0 |
| crtsh | skipped | no domain targets | 0.0 |
| alterx | skipped | no domain targets | 0.0 |
| github | skipped | no organisation given (use --github ORG) | 0.0 |
| dnsx | ok | 0 of 0 names resolve, 0 of 1 IPs have reverse DNS | 0.9 |
| tlsx | ok | 0 certificates read from 2 hosts, 0 new in-scope names | 0.8 |
| naabu | ok | 1 open ports on 1 of 1 IPs | 4.3 |
| nmap | ok | services identified on 1 ports of 1 IPs | 6.5 |
| httpx | ok | 1 live web services from 2 candidates | 3.5 |
| screenshots | ok | 1 screenshots of 1 services | 0.0 |
| whatweb | ok | fingerprinted 1 of 1 services | 3.4 |
| gau | skipped | no domain targets | 0.0 |
| katana | ok | 5 in-scope URLs | 12.6 |
| js | ok | 1 of 1 files read, 2 endpoints, 1 possible secrets | 2.5 |
| urlcheck | ok | 1 of 3 endpoints still answer | 2.5 |
| ffuf | ok | 7 paths on 1 of 1 services (common.txt) | 95.1 |
| arjun | ok | 1 hidden parameters on 1 of 1 endpoints tested (1 candidates) | 3.2 |
| nuclei-templates | ok | templates are up to date | 1.0 |
| nuclei | ok | 4 findings on 1 services | 473.9 |

