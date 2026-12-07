# Recon report: lab

Run #2 started 2026-12-07T10:31:07+05:30, took 570.2 s, profile `full`.

Targets: 127.0.0.1  
Scope: 127.0.0.1/32

**0** subdomains (0 resolve), **1** open ports, **1** live web services, **1** URLs (0 interesting endpoints), **5** fuzzed paths.

## New since last run

**New nuclei findings (4)**

- codeigniter-env @ http://127.0.0.1:8765/.env
- generic-env @ http://127.0.0.1:8765/.env
- git-config @ http://127.0.0.1:8765/.git/config
- laravel-env @ http://127.0.0.1:8765/.env

**New paths (ffuf) (5)**

- http://127.0.0.1:8765/.env
- http://127.0.0.1:8765/.git
- http://127.0.0.1:8765/.git/HEAD
- http://127.0.0.1:8765/.git/config
- http://127.0.0.1:8765/index.html

## Findings (nuclei)

Template matches. Confirm each one by hand before reporting it.

| Severity | Finding | Matched at | Template |
| --- | --- | --- | --- |
| high | Codeigniter - .env File Discovery | http://127.0.0.1:8765/.env | codeigniter-env |
| high | Generic Env File Disclosure | http://127.0.0.1:8765/.env | generic-env |
| high | Laravel - Sensitive Information Disclosure | http://127.0.0.1:8765/.env | laravel-env |
| medium | Git Configuration - Detect | http://127.0.0.1:8765/.git/config | git-config |

## Worth a manual look

| Item | Why |
| --- | --- |
| http://127.0.0.1:8765 | admin interface, login page, non-production |
| http://127.0.0.1:8765/.env | sensitive-looking file answers 200: check what it exposes |
| http://127.0.0.1:8765/.git/HEAD | sensitive-looking file answers 200: check what it exposes |
| http://127.0.0.1:8765/.git/config | sensitive-looking file answers 200: check what it exposes |
| 127.0.0.1:5432/tcp | PostgreSQL port is open |

## Live web services

| URL | Status | Title | Server | Technologies | IP | CDN |
| --- | --- | --- | --- | --- | --- | --- |
| http://127.0.0.1:8765 | 200 | Staging Admin Login | SimpleHTTP/0.6 Python/3.14.8 | Python:3.14.8, SimpleHTTP:0.6, HTTPServer[SimpleHTTP/0.6 Python/3.14.8], PasswordField[pass], Python[3.14.8] | 127.0.0.1 |  |

## Open ports

| IP | Port | Service |
| --- | --- | --- |
| 127.0.0.1 | 5432/tcp | postgresql PostgreSQL DB |

## Content discovery (ffuf)

| URL | Status | Length |
| --- | --- | --- |
| http://127.0.0.1:8765/.env | 200 | 43 |
| http://127.0.0.1:8765/.git | 301 | 0 |
| http://127.0.0.1:8765/.git/HEAD | 200 | 21 |
| http://127.0.0.1:8765/.git/config | 200 | 93 |
| http://127.0.0.1:8765/index.html | 200 | 142 |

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
| dnsgen | skipped | no domain targets | 0.0 |
| dnsx | ok | 0 of 0 names resolve, 0 of 1 IPs have reverse DNS | 0.7 |
| nmap | ok | 1 open ports on 1 of 1 IPs | 6.5 |
| httpx | ok | 1 live web services from 2 candidates | 6.8 |
| screenshots | ok | 1 screenshots of 1 services | 0.0 |
| whatweb | ok | fingerprinted 1 of 1 services | 3.1 |
| gau | skipped | no domain targets | 0.0 |
| katana | ok | 1 in-scope URLs | 10.7 |
| ffuf | ok | 5 paths on 1 of 1 services (common.txt) | 95.1 |
| nuclei | ok | 4 findings on 1 services | 446.5 |

