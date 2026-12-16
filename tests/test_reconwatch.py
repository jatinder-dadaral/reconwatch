"""Tests. Run from the project root with:  python3 -m unittest discover -s tests -v

The end-to-end tests put small fake versions of every external tool first on
PATH, so the suite needs no network access and none of the real tools.
"""

import contextlib
import functools
import io
import json
import os
import re
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from reconwatch import active, cli, discovery, export, gitosint, jsmon, report, runner, scopeimport  # noqa: E402
from reconwatch.db import DB  # noqa: E402
from reconwatch.scope import Scope  # noqa: E402
from reconwatch.targets import Target, load_targets, parse_target  # noqa: E402

FAKE_TOOL = r'''#!PYTHON
import json, os, sys
name = os.path.basename(sys.argv[0])
a = sys.argv[1:]
def arg(flag): return a[a.index(flag) + 1]
def lines(path): return open(path).read().split()
if "-version" in a:
    sys.stderr.write("[INF] Current Version: v0.0.0-fake\n"); sys.exit(0)
if os.environ.get("FAKE_FAIL") == name:
    sys.exit(3)
if name == "whois":
    print("Domain Name: X\n   Registrar: Fake Registrar Ltd\nUpdated Date:\nName Server: NS1.FAKE.NET\nabuse@fake.net")
elif name == "subfinder":
    d = arg("-d")
    extra = f"new.{d}\n" if os.environ.get("FAKE_EXTRA") or os.environ.get("FAKE_NEW_IP") else ""
    open(arg("-o"), "w").write(f"www.{d}\nADMIN.{d}\ndead.{d}\ndangling.{d}\nwild1.{d}\ncdn.not-the-target.org\n" + extra)
elif name == "assetfinder":
    print(f"api.{a[-1]}\nwww.{a[-1]}")
elif name == "amass":
    print("Session Scope" if a[0] == "enum" else f"dev.{arg('-d')}")
elif name == "alterx":
    open(arg("-o"), "w").write("staging-api.example.com\nwildcard-hit.example.com\nwww.example.com\nperm.not-the-target.org\n")
elif name == "puredns":
    # puredns filters wildcard answers itself; it may also print names nobody asked about
    open(arg("--write"), "w").write("".join(c + "\n" for c in lines(a[1]) if not c.startswith("wildcard")) + "stray.example.com\n")
elif name == "tlsx":
    with open(arg("-o"), "w") as fh:
        for h in lines(arg("-l")):
            fh.write(json.dumps({"host": h, "port": "443", "subject_cn": "www.example.com",
                                 "subject_an": ["*.example.com", "cert-only.example.com", "san.not-the-target.org"]}) + "\n")
elif name == "naabu":
    with open(arg("-o"), "w") as fh:
        for ip in lines(arg("-list")):
            for port in (22,) if os.environ.get("FAKE_CHANGE") else (22, 8080):
                fh.write(json.dumps({"ip": ip, "port": port, "protocol": "tcp"}) + "\n")
elif name == "nmap" and "-oG" in a:
    print("# Ports scanned: TCP(3;22,80,8080) UDP(0;) SCTP(0;) PROTOCOLS(0;)")
elif name == "arjun":
    urls = lines(arg("-i"))
    json.dump({urls[0]: {"headers": {}, "method": "GET", "params": ["debug", "redirect_url"]},
               "https://x.not-the-target.org/": {"method": "GET", "params": ["a"]}}, open(arg("-oJ"), "w"))
elif name == "dnsx":
    with open(arg("-o"), "w") as fh:
        if "-ptr" in a:
            for ip in lines(arg("-l")):
                fh.write(json.dumps({"host": ip, "ptr": ["mail.example.net."]}) + "\n")
        else:
            for h in lines(arg("-l")):
                if h.startswith("dead.") or (h.startswith("api.") and os.environ.get("FAKE_CHANGE")):
                    continue
                rec = {"host": h, "a": ["10.9.9.9" if h.startswith("wild") else "10.0.0.5"]}
                if h.startswith("new.") and os.environ.get("FAKE_NEW_IP"):
                    rec["a"] = ["10.0.0.6"]
                if h.startswith("dangling.") or (h.startswith("crt.") and os.environ.get("FAKE_CHANGE")):
                    rec = {"host": h, "cname": ["gone.herokuapp.com."]}
                fh.write(json.dumps(rec) + "\n")
elif name == "nmap":
    ips = lines(arg("-iL"))
    xml = '<?xml version="1.0"?><nmaprun>'
    for ip in ips:
        xml += (f'<host><address addr="{ip}" addrtype="ipv4"/><ports>'
                '<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.0"/></port>'
                + ('' if os.environ.get("FAKE_CHANGE") else
                   '<port protocol="tcp" portid="8080"><state state="open"/><service name="http-proxy"/></port>') +
                '<port protocol="tcp" portid="25"><state state="filtered"/></port></ports></host>')
    open(arg("-oX"), "w").write(xml + '<host><address addr="10.0.0.99" addrtype="ipv4"/><ports><port protocol="tcp" portid="1')
elif name == "httpx-toolkit" and "-hash" in a:
    import hashlib
    body = 'fetch("/api/v1/users?id=1");x="/img/logo.png";y="https://cdn.other.org/lib"'
    if os.environ.get("FAKE_CHANGE"):
        body += ';z="/api/v2/export";k="AKIAIOSFODNN7EXAMPLE"'
    store = arg("-store-response-dir") + "/response/h"
    os.makedirs(store, exist_ok=True)
    with open(arg("-o"), "w") as fh:
        for i, u in enumerate(lines(arg("-l"))):
            open(f"{store}/{i}.txt", "w").write(f"GET / HTTP/1.1\r\nHost: x\r\n\r\nHTTP/1.1 200 OK\r\nServer: x\r\n\r\n{body}\n\n\n{u}\n")
            fh.write(json.dumps({"url": u, "status_code": 200, "stored_response_path": f"{store}/{i}.txt",
                                 "hash": {"body_sha256": hashlib.sha256(body.encode()).hexdigest()}}) + "\n")
elif name == "httpx-toolkit" and "urlcheck" in arg("-l"):
    with open(arg("-o"), "w") as fh:
        for u in lines(arg("-l")):
            gone = "/item" in u or len(u.rsplit("/", 1)[1]) == 16      # one endpoint is dead, and so is the made-up path
            if "/admin/login" not in u:                   # one endpoint gives no answer at all
                fh.write(json.dumps({"input": u, "url": u, "status_code": 404 if gone else 200}) + "\n")
elif name == "httpx-toolkit":
    with open(arg("-o"), "w") as fh:
        for i, h in enumerate(lines(arg("-l")) + ["evil.not-the-target.org"]):
            changed = "admin" in h and os.environ.get("FAKE_CHANGE")
            rec = {"input": h, "url": "https://" + h, "status_code": 403 if "admin" in h and not changed else 200,
                   "title": "<script>alert(1)</script>", "webserver": "nginx",
                   "tech": ["Nginx", "Laravel"] if changed else ["Nginx", "PHP"], "host_ip": "10.0.0.5"}
            if "-screenshot" in a:
                shots = arg("-store-response-dir") + "/screenshot"
                os.makedirs(f"{shots}/h{i}", exist_ok=True)
                open(f"{shots}/h{i}/shot.png", "wb").write(b"png")
                rec["screenshot_path_rel"] = f"h{i}/shot.png"
            fh.write(json.dumps(rec) + "\n")
        fh.write('{"url": "https://trunc')
elif name == "whatweb":
    out = [x for x in a if x.startswith("--log-json=")][0].split("=", 1)[1]
    recs = [{"target": u, "http_status": 200, "plugins": {"Apache": {"version": ["2.4.1"]}, "Country": {"string": ["XX"]}}}
            for u in lines(arg("-i"))]
    open(out, "w").write(json.dumps(recs))
elif name == "gau":
    d = sys.stdin.read().split()[0]
    open(arg("--o"), "w").write(f"https://www.{d}/item?id=1\nhttps://www.{d}/item?id=2\nhttps://www.{d}/about\n"
                                f"https://www.{d}/view.php?file=a.pdf\nhttps://www.{d}/logo.png\n"
                                f"https://www.{d}/job/Sales-Associate\nhttps://x.not-the-target.org/a?id=1\n")
elif name == "katana":
    open(arg("-o"), "w").write("".join(u.rstrip("/") + "/admin/login\n" + u.rstrip("/") + "/static/app.js?v=3\n"
                                       for u in lines(arg("-list"))[:1]))
elif name == "ffuf":
    base = arg("-u").replace("/FUZZ", "")
    json.dump({"results": [{"url": base + "/.env", "status": 200, "length": 10, "words": 2}]}, open(arg("-o"), "w"))
elif name == "nuclei" and "-update-templates" in a:
    pass
elif name == "nuclei" and "takeover" in a:
    with open(arg("-o"), "w") as fh:
        for h in lines(arg("-l")):
            fh.write(json.dumps({"template-id": "dangling-cname", "matched-at": h, "host": h,
                                 "info": {"name": "Dangling CNAME", "severity": "info"}}) + "\n")
elif name == "nuclei":
    urls = lines(arg("-l"))
    def rec(tid, sev, at): return json.dumps({"template-id": tid, "matched-at": at, "host": at,
        "info": {"name": tid.replace("-", " "), "severity": sev, "tags": "exposure", "description": "<b>desc</b>"}}) + "\n"
    open(arg("-o"), "w").write(rec("low-thing", "low", urls[0]) + rec("git-config", "medium", urls[0] + "/.git/config") * 2
                               + rec("exposed-env", "critical", urls[0] + "/.env") + rec("x", "high", "https://evil.not-the-target.org/"))
elif name == "git" and "clone" in a:
    dest = a[-1]
    os.makedirs(dest, exist_ok=True)
    open(os.path.join(dest, "app.py"), "w").write(
        'BUCKET = "https://acme-assets.s3.amazonaws.com/x"\n'
        'API = "https://api.example.com/v1/users"\n'
        'EXTERNAL = "https://cdn.not-the-target.org/lib.js"\n'
        'AWS_KEY = "AKIAZZ99QQ88WW77XX66"\n'
        # the noise a real org's repos are full of
        'DOC_KEY = "AKIAIOSFODNN7EXAMPLE"\n'
        'NS = "http://s3.amazonaws.com/doc/2006-03-01/"\n'
        'DEMO = "s3://amzn-s3-demo-bucket/key"\n')
elif name == "trufflehog":
    dest = a[1].replace("file://", "")
    print(json.dumps({"DetectorName": "AWS", "Verified": True, "Raw": "AKIAZZ99QQ88WW77XX66SECRET",
                      "SourceMetadata": {"Data": {"Git": {"file": "app.py", "line": 4, "repository": "file://" + dest}}}}))
    print(json.dumps({"DetectorName": "FlatIO", "Verified": False, "Raw": "f" * 128,
                      "SourceMetadata": {"Data": {"Git": {"file": "yarn.lock", "line": 9, "repository": "file://" + dest}}}}))
elif name == "gitleaks":
    json.dump([{"RuleID": "aws-access-token", "Secret": "AKIAZZ99QQ88WW77XX66", "File": "app.py", "StartLine": 4}],
              open(arg("--report-path"), "w"))
'''
FAKE_NAMES = ["whois", "subfinder", "assetfinder", "amass", "alterx", "puredns", "massdns", "dnsx", "tlsx", "naabu",
              "nmap", "httpx-toolkit", "whatweb", "gau", "katana", "ffuf", "arjun", "nuclei", "git", "trufflehog", "gitleaks"]


def fake_whois(server, text, timeout=20):
    """Team Cymru's bulk answer and RADB's route list, without the network."""
    if "cymru" in server:
        return "Bulk mode; whois.cymru.com\n" + "".join(
            f"64500   | {ip} | 10.0.0.0/24 | XX | reg | 2020-01-01 | EXAMPLE-NET, XX\n"
            for ip in text.split() if ip[0].isdigit())
    return "route:      10.0.0.0/24\norigin: AS64500\n\nroute:      10.0.1.0/24\nroute:      10.0.0.0/24\n"


class TargetTests(unittest.TestCase):
    def test_kinds(self):
        self.assertEqual(parse_target("Example.COM."), [Target("domain", "example.com")])
        self.assertEqual(parse_target("https://app.example.com/login?x=1"), [Target("domain", "app.example.com")])
        self.assertEqual(parse_target("10.0.0.5:8080"), [Target("ip", "10.0.0.5", 8080)])
        self.assertEqual(parse_target("2001:db8::1"), [Target("ip", "2001:db8::1")])
        self.assertEqual([t.value for t in parse_target("192.0.2.0/30")], ["192.0.2.1", "192.0.2.2"])

    def test_rejects_junk_and_options(self):
        for bad in ("-oX", "not a host", "localhost", "10.0.0.0/8", "exa$mple.com"):
            with self.assertRaises(ValueError, msg=bad):
                parse_target(bad)

    def test_list_file_dedupes_and_skips_comments(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "t.txt"
            f.write_text("# programme scope\nexample.com\n\n10.0.0.1\nEXAMPLE.com\n")
            self.assertEqual([t.value for t in load_targets([], str(f))], ["example.com", "10.0.0.1"])


class ScopeTests(unittest.TestCase):
    def test_default_scope(self):
        s = Scope.for_targets([Target("domain", "example.com"), Target("ip", "10.0.0.1")])
        for ok in ("example.com", "a.b.example.com", "https://www.example.com:8443/x", "10.0.0.1", "http://10.0.0.1:81"):
            self.assertTrue(s.allows(ok), ok)
        for bad in ("notexample.com", "example.com.evil.org", "10.0.0.2", ""):
            self.assertFalse(s.allows(bad), bad)

    def test_exclusions_win(self):
        s = Scope.for_targets([Target("domain", "example.com")], ["admin.example.com", "*.corp.example.com"])
        self.assertFalse(s.allows("admin.example.com"))
        self.assertFalse(s.allows("vpn.corp.example.com"))
        self.assertTrue(s.allows("www.example.com"))

    def test_scope_file_with_cidr(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "scope.txt"
            f.write_text("*.example.com  # wildcard\n203.0.113.0/24\n!203.0.113.9\n")
            s = Scope.from_file(f)
            self.assertTrue(s.allows("203.0.113.7"))
            self.assertFalse(s.allows("203.0.113.9"))
            self.assertFalse(s.allows("example.com"))
            f.write_text("!only.example.com\n")
            with self.assertRaises(ValueError):
                Scope.from_file(f)

    def test_listed_host_beats_a_wildcard_exclusion(self):
        # The usual programme shape: named hosts in scope, the rest excluded.
        s = Scope(["www.example.com", "app.example.com", "*.other.com"],
                  ["*.example.com", "app.example.com", "*.dev.other.com"])
        self.assertTrue(s.allows("https://www.example.com/login"))
        self.assertFalse(s.allows("app.example.com"))       # excluded by exact name
        self.assertFalse(s.allows("mail.example.com"))      # only the wildcard covers it
        self.assertTrue(s.allows("api.other.com"))
        self.assertFalse(s.allows("x.dev.other.com"))       # wildcard include, wildcard exclude


class ParserTests(unittest.TestCase):
    def test_auth_tag_needs_a_whole_word(self):
        def tags(path):
            return active.classify_url("https://a.example.com" + path)[1]
        for path in ("/login", "/account/sign-in.php", "/oauth2/authorize", "/sso/start", "/password-reset", "/auth/"):
            self.assertIn("auth", tags(path), path)
        for path in ("/job/Sales-Associate", "/presets", "/author/bob", "/blog/unforgotten"):
            self.assertNotIn("auth", tags(path), path)

    def test_javascript_parsing(self):
        stored = "GET /a.js HTTP/1.1\r\nX-Bug-Bounty: \"/not/an/endpoint\"\r\n\r\nHTTP/1.1 200 OK\r\nA: b\r\n\r\nBODY\n\n\nhttps://a.example.com/a.js\n"
        self.assertEqual(jsmon.response_body(stored), "BODY")
        scope = Scope(["example.com", "*.example.com"])
        body = """a("/api/users/{id}/orders?sort=asc&page=2"); b='/x'; c="/static/main.css"; d="//cdn.x/y";
                  e=`https://api.example.com/v2/login`; f="https://other.org/v1/"; g="/api/users/{id}/orders?page=9&sort=z" """
        self.assertEqual(jsmon.find_endpoints(body, scope),
                         ["/api/users/{id}/orders?page=&sort=", "https://api.example.com/v2/login"])
        found = dict(jsmon.find_secrets('k="AKIAIOSFODNN7EXAMPLE"; t="ghp_' + "a" * 36 + '"; n="AKIAnotakey"'))
        self.assertEqual(set(found), {"AWS access key", "GitHub token"})
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", found["AWS access key"])
        self.assertEqual(jsmon.js_key("https://A.example.com/app.js?v=3"), "https://a.example.com/app.js")

    def test_classify_url(self):
        shape, tags = active.classify_url("https://A.example.com/view.php?file=x&ID=7")
        self.assertEqual(shape, "https://a.example.com/view.php?file=&id=")
        self.assertEqual(set(tags), {"idor", "sqli", "lfi"})
        self.assertIsNone(active.classify_url("https://a.example.com/logo.PNG"))
        self.assertIsNone(active.classify_url("javascript:alert(1)"))
        self.assertIn("sensitive-file", active.classify_url("http://a.example.com/db/backup.sql")[1])
        self.assertEqual(active.classify_url("http://a.example.com/about")[1], [])

    def test_whois_fields_do_not_run_onto_next_line(self):
        info = discovery.parse_whois("Registrar:\nUpdated Date: 2020\nOrgName:   Example Org\nName Server: NS1.X.NET\n")
        self.assertEqual(info, {"org": "Example Org", "nameservers": ["ns1.x.net"]})

    def test_alert_targets_and_order(self):
        text = "reconwatch: acme run #3: 2 change(s)\n\nNew subdomains (1):\n  a.example.com"
        req = cli.webhook_request("https://discord.com/api/webhooks/1/abc", text)
        self.assertEqual(json.loads(req.data)["content"], text)
        req = cli.webhook_request("https://api.telegram.org/botTOKEN/sendMessage?chat_id=-42", text)
        self.assertEqual(req.full_url, "https://api.telegram.org/botTOKEN/sendMessage")
        self.assertEqual((json.loads(req.data)["chat_id"], json.loads(req.data)["text"]), ("-42", text))
        for url in ("ntfy+https://push.example.org/recon", "https://ntfy.sh/recon"):
            req = cli.webhook_request(url, text)
            self.assertEqual(req.full_url, url.removeprefix("ntfy+"))
            self.assertEqual(req.get_header("Title"), "reconwatch: acme run #3: 2 change(s)")
            self.assertEqual(req.data, b"New subdomains (1):\n  a.example.com")
        # the alert leads with findings, worst first, each with its severity
        s = {"workspace": "acme", "run_id": 3, "findings": [
                {"template": "a-low", "matched_at": "https://x", "severity": "low"},
                {"template": "z-crit", "matched_at": "https://x", "severity": "critical"}],
             "diff": {"total_new": 3, "changed": [], "groups": [],
                      "new": {"host": ["n.example.com"], "finding": ["a-low @ https://x", "z-crit @ https://x"]}}}
        lines = report.diff_text(s).splitlines()
        self.assertEqual(lines[3:5], ["  [critical] z-crit @ https://x", "  [low] a-low @ https://x"])
        self.assertLess(lines.index("New nuclei findings (2):"), lines.index("New subdomains (1):"))

    def test_exports_are_safe_to_open(self):
        scope = Scope(["example.com", "*.example.com", "203.0.113.0/24", "198.51.100.7"], ["admin.example.com"])
        burp = export.burp_scope(scope)["target"]["scope"]
        self.assertEqual([r["host"] for r in burp["include"]],
                         [r"^example\.com$", r"^.+\.example\.com$", "203.0.113.0/24", "198.51.100.7"])
        self.assertEqual([r["host"] for r in burp["exclude"]], [r"^admin\.example\.com$"])
        # a page title that is a spreadsheet formula must not run when the CSV is opened
        self.assertEqual(export._cell('=HYPERLINK("http://evil","x")'), "'=HYPERLINK(\"http://evil\",\"x\")")
        self.assertEqual((export._cell(["a", "b"]), export._cell(None), export._cell(200)), ("a, b", "", "200"))

    def test_scope_import(self):
        for text, want in (("https://App.Example.com/", ("app.example.com", False)), ("*.example.com", ("*.example.com", False)),
                           ("203.0.113.0/24", ("203.0.113.0/24", False)), ("203.0.113.7", ("203.0.113.7", False)),
                           ("example.com:8443", ("example.com", False)), ("example.com/blog", ("example.com", True)),
                           ("api-*.example.com", (None, False)), ("*.example.*", (None, False)),
                           ("com.example.app", (None, False)) if False else ("Example mobile app", (None, False))):
            self.assertEqual(scopeimport.rule_for(text), want, text)
        h1 = {"handle": "Example", "name": "Example", "url": "https://hackerone.com/example", "targets": {
            "in_scope": [{"asset_identifier": "*.example.com", "asset_type": "WILDCARD"},
                         {"asset_identifier": "a.example.org, b.example.org", "asset_type": "URL", "eligible_for_bounty": False},
                         {"asset_identifier": "www.example.net/shop", "asset_type": "URL"},
                         {"asset_identifier": "com.example.app", "asset_type": "GOOGLE_PLAY_APP_ID"}],
            "out_of_scope": [{"asset_identifier": "blog.example.com/press", "asset_type": "URL"}]}}
        # a host named in a sentence is never taken as in scope, but it is excluded when the sentence says so
        prose = {"handle": "p", "targets": {
            "in_scope": [{"asset_identifier": "*.example.com", "asset_type": "WILDCARD"},
                         {"asset_identifier": "Everything except legacy.example.org", "asset_type": "OTHER"}],
            "out_of_scope": [{"asset_identifier": "Acquisitions such as old.example.com", "asset_type": "OTHER"}]}}
        prose_lines = scopeimport.build("hackerone", prose)[0]
        self.assertEqual([ln.split("#")[0].strip() for ln in prose_lines if ln and not ln.startswith("#")],
                         ["*.example.com", "!old.example.com"])
        self.assertIn("#   [other] Everything except legacy.example.org", prose_lines)
        lines, stats = scopeimport.build("hackerone", h1)
        rules = [ln.split("#")[0].strip() for ln in lines if ln and not ln.startswith("#")]
        # a path-only entry is never widened to its whole host, but it does exclude the whole host
        self.assertEqual(rules, ["*.example.com", "a.example.org", "b.example.org", "!blog.example.com"])
        self.assertEqual((stats["rules"], stats["excluded"], stats["unsupported"], stats["roots"]), (3, 1, 2, ["example.com"]))
        self.assertTrue(any("com.example.app" in ln and ln.startswith("#") for ln in lines))
        bc = {"name": "Ex", "url": "https://bugcrowd.com/engagements/ex-mbb", "targets": {"in_scope": [
            {"type": "website", "target": "Main site", "uri": "https://www.example.com"},
            {"type": "android", "target": "App", "uri": ""}], "out_of_scope": []}}
        self.assertEqual(scopeimport.handle_of("bugcrowd", bc), "ex-mbb")
        self.assertIn("www.example.com", scopeimport.build("bugcrowd", bc)[0])
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(scopeimport, "fetch_programs", lambda p: [h1]):
            said = []
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                self.assertEqual(scopeimport.run("hackerone:example", said.append), 0)
                self.assertTrue(Scope.from_file("scope-example.txt").allows("x.example.com"))
                self.assertFalse(Scope.from_file("scope-example.txt").allows("blog.example.com"))
                # a second import never overwrites a file the user may have corrected
                Path("scope-example.txt").write_text("*.example.com\n")
                self.assertEqual(scopeimport.run("hackerone:example", said.append), 0)
                self.assertEqual(Path("scope-example.txt").read_text(), "*.example.com\n")
                self.assertTrue(Path("scope-example.txt.new").is_file())
                self.assertIn("  + a.example.org", said)
                self.assertEqual(scopeimport.run("hackerone:nosuch", said.append), 1)
                self.assertEqual(scopeimport.run("gitlab:x", said.append), 2)
            finally:
                os.chdir(cwd)


class RealOutputTests(unittest.TestCase):
    """The parsers against output the real tools wrote while scanning the lab
    (tests/fixtures), so a change in a tool's format shows up here and not as
    an empty report."""
    fixtures = Path(__file__).parent / "fixtures"

    def test_nmap(self):
        ports = active.parse_nmap_xml(self.fixtures / "nmap.xml")
        self.assertEqual(ports, {"127.0.0.1:5432/tcp": {
            "ip": "127.0.0.1", "port": 5432, "proto": "tcp", "service": "postgresql",
            "product": "PostgreSQL DB", "version": "", "tunnel": ""}})

    def test_nmap_cut_short_keeps_finished_hosts(self):
        with tempfile.TemporaryDirectory() as tmp:
            text = (self.fixtures / "nmap.xml").read_text()
            cut = Path(tmp) / "nmap.xml"
            cut.write_text(text[: text.index("</host>") + len("</host>")] + "\n<host><address addr=")
            self.assertEqual(list(active.parse_nmap_xml(cut)), ["127.0.0.1:5432/tcp"])

    def test_httpx(self):
        (h,) = active.parse_httpx(self.fixtures / "httpx.jsonl")
        self.assertEqual((h["url"], h["status"], h["title"]), ("http://127.0.0.1:8765", 200, "Staging Admin Login"))
        self.assertEqual(h["webserver"], "SimpleHTTP/0.6 Python/3.14.8")
        self.assertEqual(h["tech"], ["Python:3.14.8", "SimpleHTTP:0.6"])
        self.assertEqual(h["ip"], "127.0.0.1")
        self.assertTrue(h["shot"].startswith("127.0.0.1_8765/") and h["shot"].endswith(".png"))

    def test_whatweb(self):
        self.assertEqual(active.parse_whatweb(self.fixtures / "whatweb.json"), {
            "http://127.0.0.1:8765": ["HTTPServer[SimpleHTTP/0.6 Python/3.14.8]", "PasswordField[pass]",
                                      "Python[3.14.8]"]})

    def test_nuclei(self):
        found = active.parse_nuclei(self.fixtures / "nuclei.jsonl")
        self.assertEqual(sorted(found), [
            "codeigniter-env @ http://127.0.0.1:8765/.env", "generic-env @ http://127.0.0.1:8765/.env",
            "git-config @ http://127.0.0.1:8765/.git/config", "laravel-env @ http://127.0.0.1:8765/.env"])
        f = found["git-config @ http://127.0.0.1:8765/.git/config"]
        self.assertEqual((f["severity"], f["name"]), ("medium", "Git Configuration - Detect"))
        self.assertIn("exposure", f["tags"])
        self.assertTrue(f["description"])

    def test_trufflehog(self):
        (f,) = gitosint.parse_trufflehog(self.fixtures / "trufflehog.jsonl")
        self.assertEqual((f["detector"], f["file"], f["line"]), ("PrivateKey", "throwaway.pem", 1))
        self.assertFalse(f["verified"])
        self.assertNotIn("PRIVATE", f["value"])          # the key material is never carried through

    def test_gitleaks(self):
        found = gitosint.parse_gitleaks(self.fixtures / "gitleaks.json")
        self.assertEqual({f["detector"] for f in found}, {"generic-api-key", "aws-access-token"})
        self.assertTrue(all(f["file"] == "config.py" for f in found))

    def test_noise(self):
        self.assertEqual(gitosint.noise("f" * 128, "yarn.lock", False), "lockfile checksum")
        self.assertEqual(gitosint.noise("wrqsqX", "img/delightful.svg", False), "image or asset data")
        self.assertEqual(gitosint.noise("AKIAIOSFODNN7EXAMPLE", "tests/s3.cs", False), "example or placeholder value")
        self.assertEqual(gitosint.noise("75fcb9a81e", "src/search.js", False), "")
        self.assertEqual(gitosint.noise("f" * 128, "yarn.lock", True), "")     # verified live: always kept

    def test_real_bucket(self):
        for fake in ("2006-03-01", "doc", "metadata", "logging", "my-bucket", "amzn-s3-demo-bucket", "bucket"):
            self.assertFalse(gitosint.real_bucket(fake), fake)
        for real in ("je-deployments-qa21", "acme-assets", "acme.static.prod"):
            self.assertTrue(gitosint.real_bucket(real), real)

    def test_scan_tree_survives_a_malformed_url(self):
        # A string the URL regex matches but urlsplit rejects (bad IPv6 literal)
        # must not crash the scan; the valid URL alongside it is still found.
        import tempfile

        from reconwatch.scope import Scope
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "code.py").write_text(
                'BAD = "http://[fe80::1::2]/x"\nGOOD = "https://api.example.com/v1"\n')
            tree = gitosint.scan_tree(Path(d), Scope(["example.com", "*.example.com"]))
        self.assertIn("https://api.example.com/v1", tree["urls"])
        self.assertIn("api.example.com", tree["hosts"])


class DBTests(unittest.TestCase):
    def test_new_and_changed(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = DB(Path(tmp) / "r.db")
            r1 = db.start_run("t1", ["x"], "default")
            db.upsert(r1, "http", {"https://a": {"status": 200, "title": "A"}}, track=("status", "title"))
            self.assertTrue(db.is_first_run(r1))
            r2 = db.start_run("t2", ["x"], "default")
            db.upsert(r2, "http", {"https://a": {"status": 403, "title": "A"}, "https://b": {"status": 200, "title": "B"}},
                      track=("status", "title"))
            self.assertFalse(db.is_first_run(r2))
            self.assertEqual([k for k, _ in db.new(r2, "http")], ["https://b"])
            (url, now, was), = db.changed(r2, "http")
            self.assertEqual((url, was["status"], now["status"]), ("https://a", 200, 403))
            r3 = db.start_run("t3", ["x"], "default")
            db.upsert(r3, "http", {"https://a": {"status": 403, "title": "A"}}, track=("status", "title"))
            self.assertEqual((db.new(r3, "http"), db.changed(r3, "http")), ([], []))
            db.close()


class EndToEndTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.bin = root / "bin"
        self.bin.mkdir()
        for name in FAKE_NAMES:
            tool = self.bin / name
            tool.write_text(FAKE_TOOL.replace("PYTHON", sys.executable, 1))
            tool.chmod(tool.stat().st_mode | stat.S_IXUSR)
        self.out = root / "data"
        # The tests bring their own ffuf wordlist: the system ones are not
        # present everywhere (CI runners, non-Kali machines).
        self.wordlist = root / "words.txt"
        self.wordlist.write_text(".env\nadmin\n")
        for patcher in (
            # PATH holds only the fakes: a tool without a fake is reported as
            # missing instead of the real one sending traffic from a test run.
            mock.patch.dict(os.environ, {"PATH": str(self.bin)}),
            mock.patch.object(runner, "EXTRA_DIRS", []),
            mock.patch.object(active, "DEFAULT_WORDLISTS", [str(self.wordlist)]),
            mock.patch.object(discovery, "fetch_crtsh", lambda d, timeout=60: {f"*.{d}", f"crt.{d}", "junk@mail"}),
            mock.patch.object(discovery, "_wildcard_ips", lambda d: {"10.9.9.9"}),
            mock.patch.object(discovery, "_whois_query", fake_whois),
            mock.patch.object(discovery, "_public", lambda ip: True),      # the fakes use private addresses
            mock.patch.object(discovery, "_resolve_with_socket", lambda names: {n: [] for n in names}),
            mock.patch.object(runner, "find_chrome", lambda: "/bin/true"),
            mock.patch.object(cli.sys, "stdin", io.StringIO("")),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def _run(self, *argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli.main([*argv, "-o", str(self.out)])
        return code, buf.getvalue()

    def _latest(self, workspace="example.com"):
        run_dir = (self.out / workspace / "latest").resolve()
        return run_dir, json.loads((run_dir / "summary.json").read_text())

    def test_full_run_on_domain(self):
        code, output = self._run("Example.com", "-y", "-p", "full", "-H", "X-Bug-Bounty: tester")
        self.assertEqual(code, 0, output)
        run_dir, s = self._latest()
        names = {h["name"]: h for h in s["hosts"]}
        # every source contributed, out-of-scope and wildcard-only names were dropped
        self.assertEqual(set(names), {"example.com", "www.example.com", "admin.example.com", "dead.example.com",
                                      "dangling.example.com", "api.example.com", "dev.example.com",
                                      "crt.example.com", "staging-api.example.com", "wild1.example.com",
                                      "cert-only.example.com"})
        # a single-source name that only matches wildcard DNS is listed but never probed
        self.assertTrue(names["wild1.example.com"]["wildcard"])
        self.assertFalse(names["www.example.com"]["wildcard"])
        self.assertEqual(names["www.example.com"]["sources"], ["assetfinder", "subfinder", "tlsx"])
        self.assertNotIn("tlsx", names["example.com"]["sources"])     # *.example.com on a certificate names nothing
        # permutations: only names that were asked about and that puredns resolved
        self.assertEqual(names["staging-api.example.com"]["sources"], ["alterx"])
        # a name seen only in a certificate is added, resolved and probed
        self.assertEqual((names["cert-only.example.com"]["sources"], names["cert-only.example.com"]["ips"]),
                         (["tlsx"], ["10.0.0.5"]))
        self.assertNotIn("wild1.example.com", (run_dir / "tlsx_targets.txt").read_text())
        self.assertEqual(names["dead.example.com"]["ips"], [])
        self.assertTrue(s["diff"]["first_run"])
        # ports: open ones only, and the truncated last host did not break parsing
        self.assertEqual([(p["port"], p["service"]) for p in s["ports"]], [(22, "ssh"), (8080, "http-proxy")])
        # the web port nmap found is probed as well; dead and dangling hosts are not
        candidates = (run_dir / "probe_candidates.txt").read_text().split()
        self.assertIn("www.example.com:8080", candidates)
        self.assertNotIn("dead.example.com", candidates)
        self.assertNotIn("dangling.example.com", candidates)
        self.assertNotIn("wild1.example.com", candidates)
        self.assertNotIn("10.9.9.9", (run_dir / "nmap_targets.txt").read_text())
        self.assertIn("cert-only.example.com", candidates)
        # naabu looks at nmap's port list; nmap then only identifies what naabu found open
        log = (run_dir / "pipeline.log").read_text()
        self.assertRegex(log, r"/naabu .*-p 22,80,8080 ")
        self.assertRegex(log, r"/nmap .*-sV .*-p 22,8080 ")
        self.assertNotRegex(log, r"/nmap .*-sV .*--top-ports")
        # networks are leads: the ASN and what it announces, nothing scanned
        self.assertEqual([(n["asn"], n["name"], n["prefixes"]) for n in s["networks"]],
                         [("AS64500", "EXAMPLE-NET, XX", ["10.0.0.0/24", "10.0.1.0/24"])])
        # nuclei: sorted by severity, duplicates and out-of-scope matches dropped
        self.assertEqual([(f["severity"], f["template"]) for f in s["findings"]],
                         [("critical", "exposed-env"), ("medium", "git-config"), ("low", "low-thing"),
                          ("info", "dangling-cname")])
        # the takeover pass gets names with a CNAME even though they have no live URL
        self.assertEqual((run_dir / "takeover_hosts.txt").read_text().split(), ["dangling.example.com"])
        self.assertIn("nuclei -update-templates", (run_dir / "pipeline.log").read_text())
        # JavaScript: the crawled file is fetched once, assets and third-party URLs are not endpoints
        self.assertEqual(s["js"]["endpoints"], ["admin.example.com/api/v1/users?id="])
        self.assertEqual((s["counts"]["js_files"], s["js"]["secrets"]), (1, []))
        urls = {h["url"]: h for h in s["live"]}
        self.assertIn("https://admin.example.com", urls)
        self.assertNotIn("https://evil.not-the-target.org", urls)
        self.assertEqual(urls["https://www.example.com"]["whatweb"], ["Apache[2.4.1]"])
        self.assertTrue(urls["https://www.example.com"]["screenshot"].startswith("httpx_store/screenshot/"))
        self.assertTrue((run_dir / urls["https://www.example.com"]["screenshot"]).is_file())
        # URLs: static and out-of-scope dropped, ?id=1 and ?id=2 collapse into one endpoint
        shapes = {u["shape"]: u for u in s["urls"]}
        self.assertEqual(shapes["https://www.example.com/item?id="]["tags"], ["idor", "sqli"])
        self.assertEqual(shapes["https://www.example.com/view.php?file="]["sources"], ["gau"])
        # endpoints are listed best lead first, and "Associate" is not an auth page;
        # the one that no longer exists goes last
        self.assertEqual([(u["tags"], u.get("status")) for u in s["urls"]],
                         [(["lfi"], 200), (["admin", "auth"], None), (["idor", "sqli"], 404)])
        # liveness asks for the shape, never for an archived URL with its values
        asked = (run_dir / "urlcheck.txt").read_text().split()
        self.assertIn("https://www.example.com/item?id=", asked)
        self.assertFalse(any("id=1" in u or "a.pdf" in u for u in asked))
        # arjun gets live endpoints without their query, never the dead one
        self.assertEqual((run_dir / "arjun_urls.txt").read_text().split(),
                         ["https://www.example.com/view.php", "https://admin.example.com/admin/login"])
        self.assertEqual(s["params"], [{"url": "https://www.example.com/view.php", "params": ["debug", "redirect_url"],
                                        "tags": ["redirect/ssrf"]}])
        self.assertRegex(log, r"/arjun .*--headers 'X-Bug-Bounty: tester'")
        self.assertFalse(any("Associate" in k for k in shapes))
        self.assertFalse(any("not-the-target" in k or "logo.png" in k for k in shapes))
        self.assertEqual(s["counts"]["urls"], 7)
        self.assertTrue(all(p["url"].endswith("/.env") for p in s["paths"]) and s["paths"])
        why = {a["item"]: a["why"] for a in s["attention"]}
        self.assertIn("subdomain takeover", why["dangling.example.com"])
        self.assertIn("403", why["https://admin.example.com"])
        self.assertTrue(any("sensitive" in w for item, w in why.items() if item.endswith("/.env")))
        self.assertEqual(s["whois"]["example.com"]["registrar"], "Fake Registrar Ltd")
        # the custom header reaches the web tools, and hostile titles are escaped
        log = (run_dir / "pipeline.log").read_text()
        for tool in ("httpx-toolkit", "katana", "whatweb", "ffuf", "nuclei"):
            self.assertRegex(log, rf"{tool} .*-H 'X-Bug-Bounty: tester'")
        self.assertRegex(log, r"httpx-toolkit .*js_urls.txt.*-H 'X-Bug-Bounty: tester'")
        self.assertRegex(log, r"nuclei .*takeover_hosts.txt.*-H 'X-Bug-Bounty: tester'")
        page = (run_dir / "report.html").read_text()
        # per-host view: one card holds a host's services, ports, findings and leads; plus a gallery
        cards = {c["name"]: c for c in report.host_view(s)}
        www = cards["www.example.com"]
        self.assertEqual(([h["url"] for h in www["services"]], [p["port"] for p in www["ports"]]),
                         (["https://www.example.com", "https://www.example.com:8080"], [22, 8080]))
        self.assertEqual(len(www["urls"]), 2)
        self.assertEqual([p["url"] for p in www["params"]], ["https://www.example.com/view.php"])
        self.assertEqual([a["item"] for a in cards["dangling.example.com"]["attention"]], ["dangling.example.com"])
        self.assertNotIn("dead.example.com", cards)          # nothing on it, so no card
        self.assertTrue(report.host_view(s)[0]["findings"])  # hosts with findings come first
        for marker in ('<details class="host"', 'class="gallery"', 'th class="sort"', 'class="tf"'):
            self.assertIn(marker, page, marker)
        # one tab per non-empty section, each nav entry carrying the section's count
        nav = dict(re.findall(r'<a href="#([a-z]+)"><span>.*?</span>(?:<span class="n" data-n="(\d+)")?', page))
        self.assertEqual(set(nav), {"overview", "findings", "leads", "hosts", "web", "ports", "js", "infra", "history"})
        self.assertEqual(nav["findings"], str(len(s["findings"])))
        self.assertEqual(nav["web"], str(len(s["live"])))
        self.assertNotIn("github", nav)                      # no --github: no empty tab
        for sid in nav:
            self.assertIn(f'<section class="tab" id="{sid}">', page)
        # self-contained: nothing loaded from elsewhere
        self.assertNotRegex(page, r"<(script|link|img)[^>]+(src|href)=\"https?:")
        # exports: a Burp scope and CSV tables
        burp = json.loads((run_dir / "export" / "burp_scope.json").read_text())["target"]["scope"]
        self.assertEqual([r["host"] for r in burp["include"]], [r"^example\.com$", r"^.+\.example\.com$"])
        import csv
        rows = list(csv.DictReader((run_dir / "export" / "services.csv").read_text().splitlines()))
        self.assertEqual(len(rows), len(s["live"]))
        self.assertEqual(rows[0]["title"], "<script>alert(1)</script>")
        self.assertEqual(len((run_dir / "export" / "findings.csv").read_text().splitlines()), 5)
        self.assertEqual(s["hosts"][0]["first_seen"], s["started"][:10])
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertNotIn("<b>desc</b>", page)
        self.assertNotIn("<script>", (run_dir / "report.md").read_text())

    def test_second_run_reports_only_what_is_new(self):
        self.assertEqual(self._run("example.com", "-y")[0], 0)
        code, output = self._run("example.com", "-y")
        self.assertEqual(self._latest()[1]["diff"]["total_new"], 0, output)
        with mock.patch.dict(os.environ, {"FAKE_EXTRA": "1"}):
            code, output = self._run("example.com", "-y")
        diff = self._latest()[1]["diff"]
        self.assertFalse(diff["first_run"])
        self.assertEqual(diff["new"]["host"], ["new.example.com"])
        self.assertEqual(diff["new"]["http"], ["https://new.example.com", "https://new.example.com:8080"])
        self.assertIn("New subdomains (1)", output)

    def test_passive_profile_sends_nothing_to_the_target(self):
        code, output = self._run("example.com", "-p", "passive")      # no -y needed
        self.assertEqual(code, 0, output)
        run_dir, s = self._latest()
        log = (run_dir / "pipeline.log").read_text()
        for tool in ("nmap", "naabu", "tlsx", "httpx-toolkit", "whatweb", "katana", "ffuf", "nuclei", "puredns",
                     "alterx", "arjun", "amass"):
            self.assertNotIn(f"/{tool} ", log)
        self.assertEqual((s["counts"]["live"], s["counts"]["open_ports"]), (0, 0))
        self.assertGreater(s["counts"]["interesting_urls"], 0)

    def test_excluded_host_never_reaches_active_tools(self):
        code, output = self._run("example.com", "-y", "-x", "admin.example.com")
        run_dir, s = self._latest()
        for f in ("hosts_all.txt", "probe_candidates.txt", "live_urls.txt"):
            self.assertNotIn("admin.example.com", (run_dir / f).read_text(), f)

    def test_nmap_scans_alone_without_naabu(self):
        self.assertEqual(self._run("example.com", "-y", "--skip", "naabu")[0], 0)
        run_dir, s = self._latest()
        self.assertRegex((run_dir / "pipeline.log").read_text(), r"/nmap .*-sV .*--top-ports 1000 ")
        self.assertEqual([p["port"] for p in s["ports"]], [22, 8080])
        # and naabu's ports are kept, without service names, when nmap is the one left out
        self.assertEqual(self._run("example.com", "-y", "--skip", "nmap")[0], 0)
        self.assertEqual([(p["port"], p["service"]) for p in self._latest()[1]["ports"]], [(22, ""), (8080, "")])

    def test_ip_target_with_port(self):
        code, output = self._run("10.0.0.5:8443", "-y", "--skip", "screenshots")
        self.assertEqual(code, 0, output)
        run_dir, s = self._latest("10.0.0.5")
        self.assertEqual(s["hosts"], [])
        self.assertEqual(s["reverse_dns"], {"10.0.0.5": ["mail.example.net"]})
        self.assertEqual({h["url"] for h in s["live"]},
                         {"https://10.0.0.5", "https://10.0.0.5:8443", "https://10.0.0.5:8080"})
        self.assertIn("skipped: no domain targets", output)
        self.assertNotIn("-screenshot", (run_dir / "pipeline.log").read_text())

    def test_changes_and_disappearances_are_reported(self):
        self.assertEqual(self._run("example.com", "-y")[0], 0)
        self.assertEqual(self._run("example.com", "-y")[0], 0)
        self.assertEqual(self._latest()[1]["diff"]["total_new"], 0, self._latest()[1]["diff"])
        with mock.patch.dict(os.environ, {"FAKE_CHANGE": "1"}):
            code, output = self._run("example.com", "-y")
        run_dir, s = self._latest()
        d = s["diff"]
        groups = {g["label"]: g["items"] for g in d["groups"]}
        # DNS: a known name stopped resolving, another got a CNAME that leads nowhere
        self.assertIn("api.example.com: stopped resolving", groups["DNS changes"])
        self.assertIn("crt.example.com: CNAME none -> gone.herokuapp.com", groups["DNS changes"])
        self.assertTrue(any(i.startswith("crt.example.com: CNAME to gone.herokuapp.com") for i in d["new"]["attention"]),
                        d["new"]["attention"])
        # ports and services that went away
        self.assertEqual(groups["Ports no longer open"], ["10.0.0.5:8080/tcp"])
        self.assertEqual(groups["Web services no longer answering"],
                         ["https://api.example.com", "https://api.example.com:8080",
                          "https://crt.example.com", "https://crt.example.com:8080"])
        # a web port found earlier is still probed after nmap stops reporting it
        self.assertIn("www.example.com:8080", (run_dir / "probe_candidates.txt").read_text().split())
        # status and technology changes on a known service
        changed = {c["url"]: c["changes"] for c in d["changed"]}
        self.assertEqual(changed["https://admin.example.com"], ["status 403 -> 200", "technologies +Laravel, -PHP"])
        # JavaScript: same file, new content, with a new endpoint and a key in it
        self.assertEqual(groups["JavaScript files that changed"], ["https://admin.example.com/static/app.js"])
        self.assertEqual(d["new"]["js_endpoint"], ["admin.example.com/api/v2/export"])
        self.assertEqual(len(d["new"]["secret"]), 1)
        page = (run_dir / "report.html").read_text() + (run_dir / "report.md").read_text() + output
        self.assertIn("AKIAIO...MPLE", page)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", page + (run_dir / "summary.json").read_text())
        self.assertIn("Ports no longer open (1)", output)
        # history: every reported change is kept as an event, per run
        runs = {r["run"]: r for r in s["history"]["runs"]}
        self.assertEqual((runs[1]["new"], runs[2]["new"], runs[3]["gone"]), (0, 0, 5))
        self.assertGreater(runs[3]["changed"], 2)
        events = {(e["kind"], e["key"], e["event"]): e["detail"] for e in s["history"]["events"]}
        self.assertEqual(events[("host", "api.example.com", "changed")], "stopped resolving")
        self.assertEqual(events[("http", "https://admin.example.com", "changed")],
                         "status 403 -> 200; technologies +Laravel, -PHP")
        self.assertIn(("port", "10.0.0.5:8080/tcp", "gone"), events)
        self.assertIn("## History", (run_dir / "report.md").read_text())
        self.assertIn("<h2>History</h2>", (run_dir / "report.html").read_text())

    def test_reviewed_items_move_out_of_the_way(self):
        full = ("example.com", "-y", "-p", "full", "--ffuf-hosts", "50")
        self.assertEqual(self._run(*full)[0], 0)
        code, output = self._run("example.com", "--reviewed", "dangling.example.com", "--reviewed",
                                 "https://admin.example.com/.env", "--reviewed", "nothing.example.com")
        self.assertEqual(code, 1)                      # one of the three matched nothing
        self.assertIn("no item or finding matches 'nothing.example.com'", output)
        self.assertEqual(self._run(*full)[0], 0)
        run_dir, s = self._latest()
        state = {a["item"]: a["reviewed"] for a in s["attention"]}
        self.assertTrue(state["dangling.example.com"] and state["https://admin.example.com/.env"])
        self.assertFalse(state["https://admin.example.com"])
        # an item also matches the findings on it; other findings are untouched
        self.assertEqual({f["template"] for f in s["findings"] if f["reviewed"]}, {"exposed-env", "dangling-cname"})
        self.assertIn("2 more were marked as reviewed", (run_dir / "report.md").read_text())
        self.assertIn("2 reviewed</summary>", (run_dir / "report.html").read_text())
        self.assertEqual(self._run("-n", "example.com", "--unreviewed", "dangling.example.com")[0], 0)
        self._run("example.com", "-y")
        self.assertFalse({a["item"]: a["reviewed"] for a in self._latest()[1]["attention"]}["dangling.example.com"])
        self.assertEqual(self._run("-n", "nosuch", "--reviewed", "x")[0], 1)

    def test_a_failed_run_raises_an_alert(self):
        sent = []
        with mock.patch.object(cli, "notify", lambda url, text: sent.append(text) or "sent"):
            self.assertEqual(self._run("example.com", "-y", "--webhook", "https://hooks.example.org/x")[0], 0)
            self.assertEqual(sent, [])                 # first run, nothing failed: no message
            with mock.patch.dict(os.environ, {"FAKE_FAIL": "whatweb", "FAKE_EXTRA": "1"}):
                code, output = self._run("example.com", "-y", "--webhook", "https://hooks.example.org/x")
        self.assertEqual(code, 1)
        self.assertEqual(len(sent), 1)
        self.assertIn("run #2 had failing stages: whatweb", sent[0])
        self.assertIn("New subdomains (1)", sent[0])

    def _logged(self, pattern):
        import re
        return re.findall(pattern, (self._latest()[0] / "pipeline.log").read_text())

    def test_default_profile_leaves_amass_to_full(self):
        self.assertEqual(self._run("example.com", "-y")[0], 0)
        run_dir, s = self._latest()
        self.assertNotIn("/amass ", (run_dir / "pipeline.log").read_text())
        self.assertNotIn("dev.example.com", {h["name"] for h in s["hosts"]})
        # screenshots come from the one httpx pass, not from a second tool
        log = (run_dir / "pipeline.log").read_text()
        self.assertEqual(len([ln for ln in log.splitlines() if "/httpx-toolkit " in ln and "probe_candidates" in ln]), 1)
        self.assertIn(" -screenshot ", log)
        self.assertEqual(s["counts"]["screenshots"], s["counts"]["live"])

    def test_capped_stages_take_new_assets_first_then_rotate(self):
        args = ("example.com", "-y", "-p", "full", "--ffuf-hosts", "3", "--max-ips", "1")
        fuzz = r"-u (\S+)/FUZZ"
        self.assertEqual(self._run(*args)[0], 0)
        first = self._logged(fuzz)
        self.assertEqual(len(first), 3)
        # second run: the cap moves on to services the first run did not reach
        self._run(*args)
        second = self._logged(fuzz)
        self.assertFalse(set(first) & set(second))
        # a new host jumps the queue, in ffuf and in nmap
        with mock.patch.dict(os.environ, {"FAKE_NEW_IP": "1"}):
            code, output = self._run(*args)
        third = self._logged(fuzz)
        self.assertEqual(set(third[:2]), {"https://new.example.com", "https://new.example.com:8080"})
        self.assertFalse(set(third) & set(first + second))
        self.assertEqual((self._latest()[0] / "nmap_targets.txt").read_text().split(), ["10.0.0.6"])
        self.assertIn("fuzzed for the first time", output)

    def test_two_runs_cannot_share_a_workspace(self):
        held = cli.lock_workspace(self.out / "example.com")
        self.assertIsNotNone(held)
        code, output = self._run("example.com", "-y")
        self.assertEqual(code, 75)
        self.assertIn("Another reconwatch run", output)
        self.assertFalse((self.out / "example.com" / "runs").exists())
        held.close()
        self.assertEqual(self._run("example.com", "-y")[0], 0)

    def test_keep_deletes_older_run_folders(self):
        for _ in range(3):
            code, output = self._run("example.com", "-y", "-p", "passive", "--keep", "2")
        runs = sorted(p.name for p in (self.out / "example.com" / "runs").iterdir())
        self.assertEqual(len(runs), 2)
        self.assertIn("deleted 1 older run folder", output)
        run_dir, s = self._latest()
        self.assertEqual(run_dir.name, runs[-1])
        self.assertEqual(len(s["history"]["runs"]), 3)          # the history is in the database

    def test_resume_continues_an_interrupted_run(self):
        args = ("example.com", "-y", "-p", "full", "--ffuf-hosts", "50")

        def ctrl_c(ctx):
            runner.STOP.set()

        with mock.patch.object(active, "ffuf_stage", ctrl_c):
            code, _ = self._run(*args)
        self.assertEqual(code, 130)
        run_dir, s = self._latest()
        self.assertTrue(s["interrupted"])
        self.assertEqual(s["findings"], [])
        state = json.loads((run_dir / "run.json").read_text())
        self.assertEqual(state["status"], "interrupted")

        code, output = self._run(*args, "--resume")
        self.assertEqual(code, 0, output)
        self.assertIn("resuming: run #1", output)
        resumed_dir, s = self._latest()
        self.assertEqual(resumed_dir, run_dir)
        self.assertEqual((s["run_id"], s["interrupted"]), (1, False))
        self.assertTrue(s["diff"]["first_run"])
        self.assertTrue(s["findings"] and s["paths"])
        # every tool command ran exactly once across the two attempts: what had
        # finished was reused, what the interruption cut off ran now
        ran = self._logged(r"(?m)^\$ (.+)$")
        self.assertEqual(len(ran), len(set(ran)))
        self.assertEqual(len(ran), len((run_dir / "commands.jsonl").read_text().splitlines()))
        self.assertTrue(self._logged(r"(?m)^# reused the finished output of: \S*/naabu "))
        self.assertTrue(self._logged(r"(?m)^\$ \S*/ffuf "))
        self.assertIn("kept the output of", output)
        self.assertEqual(json.loads((run_dir / "run.json").read_text())["status"], "complete")
        # a finished run is not resumed: a new one starts
        code, output = self._run(*args, "--resume")
        self.assertIn("Nothing to resume", output)
        self.assertEqual(self._latest()[1]["run_id"], 2)
        self.assertEqual(self._latest()[1]["diff"]["total_new"], 0, self._latest()[1]["diff"])

    def test_nuclei_scans_everything_only_every_n_days(self):
        args = ("example.com", "-y", "-p", "full", "--nuclei-full-every", "7")
        self.assertEqual(self._run(*args)[0], 0)
        run_dir, s = self._latest()
        everything = (run_dir / "nuclei_targets.txt").read_text().split()
        self.assertEqual(everything, (run_dir / "live_urls.txt").read_text().split())
        earlier = {f["template"] + " @ " + f["matched_at"] for f in s["findings"]}

        with mock.patch.dict(os.environ, {"FAKE_EXTRA": "1"}):
            code, output = self._run(*args)
        run_dir, s = self._latest()
        scanned = (run_dir / "nuclei_targets.txt").read_text().split()
        self.assertTrue(scanned and all("new.example.com" in u for u in scanned), scanned)
        self.assertIn("earlier findings kept", output)
        now = {f["template"] + " @ " + f["matched_at"] for f in s["findings"]}
        self.assertTrue(earlier < now)                           # nothing known was dropped
        self.assertTrue(all("new.example.com" in str(f) for f in s["diff"]["new"].get("finding", [])))

        # no new services: nothing to scan, the findings stay
        code, output = self._run(*args)
        self.assertIn("[nuclei] skipped", output)
        self.assertEqual(earlier, {f["template"] + " @ " + f["matched_at"] for f in self._latest()[1]["findings"]})

        # a week later everything is scanned again
        db = DB(self.out / "example.com" / "recon.db")
        last = db.data("_meta")["nuclei_full"]
        db.upsert(last["run"], "_meta", {"nuclei_full": {**last, "at": "2020-01-01T00:00:00+00:00"}})
        db.close()
        self.assertEqual(self._run(*args)[0], 0)
        run_dir, _ = self._latest()
        self.assertEqual((run_dir / "nuclei_targets.txt").read_text().split(),
                         (run_dir / "live_urls.txt").read_text().split())

    @unittest.skipIf(sys.version_info < (3, 11), "tomllib needs Python 3.11")
    def test_config_file(self):
        root = Path(self.tmp.name)
        (root / "words2.txt").write_text("admin\n")
        config = root / "example.toml"
        config.write_text('targets = ["example.com"]\nauthorized = true\nprofile = "full"\n'
                          'header = ["X-Bug-Bounty: tester"]\nffuf-hosts = 2\nwordlist = "words2.txt"\n'
                          'skip = "nuclei"\n')
        code, output = self._run("-c", str(config))
        self.assertEqual(code, 0, output)
        _, s = self._latest()
        self.assertEqual(s["profile"], "full")
        self.assertEqual(len(self._logged(r"-u (\S+)/FUZZ")), 2)
        self.assertTrue(self._logged(r"words2\.txt .* -H 'X-Bug-Bounty: tester'"))
        self.assertFalse(self._logged(r"(?m)^\$ \S*/nuclei "))
        # the command line wins over the file
        self._run("-c", str(config), "-p", "passive", "--skip", "")
        self.assertFalse(self._logged(r"(?m)^\$ \S*/naabu "))
        for bad in ('nope = 1\n', 'threads = "many"\n', 'profile = "loud"\n', 'doctor = true\n', 'targets = "x"\n'):
            config.write_text(bad)
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                self._run("-c", str(config))

    def test_github_osint(self):
        repos = [
            {"full_name": "acme/web", "clone_url": "https://github.com/acme/web.git",
             "pushed_at": "2026-02-02T00:00:00Z", "fork": False, "archived": False, "size": 10,
             "html_url": "https://github.com/acme/web"},
            {"full_name": "acme/forked", "clone_url": "https://github.com/acme/forked.git",
             "pushed_at": "2026-03-03T00:00:00Z", "fork": True, "archived": False, "size": 5,
             "html_url": "https://github.com/acme/forked"},
        ]
        args = ("example.com", "-y", "-p", "passive", "--github", "acme")
        with mock.patch.object(gitosint, "fetch_repos", lambda org, token="": (list(repos), "")):
            code, output = self._run(*args)
            self.assertEqual(code, 0, output)
            run_dir, s = self._latest()
            g = s["github"]
            self.assertEqual((g["repos"], g["scanned"]), (2, 1))          # the fork is not cloned
            self.assertTrue(any(x["verified"] for x in g["secrets"]))
            self.assertTrue(any(b["name"] == "acme-assets" for b in g["buckets"]))
            self.assertEqual([u["url"] for u in g["urls"]], ["https://api.example.com/v1/users"])  # third-party dropped
            # a hostname found in the org's code joins the run through the scope check
            self.assertIn("api.example.com", [h["name"] for h in s["hosts"]])
            self.assertNotIn("cdn.not-the-target.org", [h["name"] for h in s["hosts"]])
            # a verified secret is pushed to the top of the manual-look list
            self.assertTrue(any("verified live secret" in a["why"] for a in s["attention"]))
            self.assertIn("## GitHub OSINT", (run_dir / "report.md").read_text())
            self.assertIn("<h2>GitHub OSINT</h2>", (run_dir / "report.html").read_text())
            # the clone never leaks the run's temp path into the report
            self.assertNotIn(str(run_dir), (run_dir / "report.html").read_text())
            # false positives are kept out of the report but listed for checking
            self.assertEqual({b["name"] for b in g["buckets"]}, {"acme-assets"})   # not doc, 2006-03-01, a demo
            self.assertFalse(any("EXAMPLE" in x["value"] or x["file"] == "yarn.lock" for x in g["secrets"]))
            self.assertEqual([(x["file"], x["noise"]) for x in g["noise"]], [("yarn.lock", "lockfile checksum")])
            self.assertEqual(g["hidden"], 2)          # the lockfile hit and the documentation key
            self.assertIn("2 likely false positives", (run_dir / "report.md").read_text())
            # the clone and the scanner's raw output (full secrets) are gone; the redacted result stays
            self.assertFalse((run_dir / "github").exists())
            self.assertEqual(sorted(p.name for p in (run_dir / "github_scan").iterdir()), ["acme_web.result.json"])
            self.assertNotIn("AKIAZZ99QQ88WW77XX66SECRET", (run_dir / "github_scan" / "acme_web.result.json").read_text())
            # second run: the baseline means nothing shows as new
            self.assertEqual(self._run(*args)[0], 0)
        self.assertEqual(self._latest()[1]["diff"]["total_new"], 0, self._latest()[1]["diff"])

    def test_github_keep_clones(self):
        repos = [{"full_name": "acme/web", "clone_url": "https://github.com/acme/web.git",
                  "pushed_at": "2026-02-02T00:00:00Z", "fork": False, "archived": False, "size": 10,
                  "html_url": "https://github.com/acme/web"}]
        with mock.patch.object(gitosint, "fetch_repos", lambda org, token="": (list(repos), "")):
            code, output = self._run("--only", "github", "--github", "acme", "--github-keep-clones")
        self.assertEqual(code, 0, output)
        run_dir, _ = self._latest(workspace="acme")
        self.assertTrue((run_dir / "github" / "acme_web" / "app.py").is_file())
        self.assertTrue((run_dir / "github_scan" / "acme_web.trufflehog.jsonl").is_file())

    def test_resume_does_not_clone_a_scanned_repo_again(self):
        repos = [{"full_name": f"acme/{n}", "clone_url": f"https://github.com/acme/{n}.git",
                  "pushed_at": f"2026-0{i}-01T00:00:00Z", "fork": False, "archived": False, "size": 10,
                  "html_url": f"https://github.com/acme/{n}"} for i, n in ((2, "web"), (1, "api"))]
        real_clone, cloned = gitosint._clone, []

        def ctrl_c_on_second(ctx, git, repo, dest, depth):
            cloned.append(repo["full_name"])
            if len(cloned) == 2:
                runner.STOP.set()
                return False
            return real_clone(ctx, git, repo, dest, depth)

        def record(ctx, git, repo, dest, depth):
            cloned.append(repo["full_name"])
            return real_clone(ctx, git, repo, dest, depth)

        args = ("--only", "github", "--github", "acme")
        with mock.patch.object(gitosint, "fetch_repos", lambda org, token="": (list(repos), "")):
            with mock.patch.object(gitosint, "_clone", ctrl_c_on_second):
                self.assertEqual(self._run(*args)[0], 130)
            run_dir, _ = self._latest(workspace="acme")
            self.assertFalse((run_dir / "github").exists())         # deleted even though the run was stopped
            cloned.clear()
            with mock.patch.object(gitosint, "_clone", record):
                code, output = self._run(*args, "--resume")
        self.assertEqual(code, 0, output)
        self.assertEqual(cloned, ["acme/api"])                       # acme/web came from its saved result
        self.assertEqual(self._latest(workspace="acme")[1]["github"]["scanned"], 2)

    def test_github_without_an_org_is_skipped(self):
        code, output = self._run("example.com", "-y", "-p", "passive")
        self.assertEqual(code, 0, output)
        self.assertIn("[github] skipped", output)
        self.assertEqual(self._latest()[1]["github"]["repos"], 0)

    def test_github_only_run_needs_no_target(self):
        repos = [
            {"full_name": "acme/web", "clone_url": "https://github.com/acme/web.git",
             "pushed_at": "2026-02-02T00:00:00Z", "fork": False, "archived": False, "size": 10,
             "html_url": "https://github.com/acme/web"},
        ]
        with mock.patch.object(gitosint, "fetch_repos", lambda org, token="": (list(repos), "")):
            code, output = self._run("--only", "github", "--github", "acme")   # no target given
            self.assertEqual(code, 0, output)
        run_dir, s = self._latest(workspace="acme")   # workspace is named after the org
        self.assertEqual(s["github"]["repos"], 1)
        # a verified secret in the org's code is still found without any target
        self.assertTrue(any(x["verified"] for x in s["github"]["secrets"]))
        # only the tabs that apply: the verified secret is a lead, and makes no fake host card
        page = (run_dir / "report.html").read_text()
        self.assertEqual(re.findall(r'<section class="tab" id="([a-z]+)">', page), ["overview", "leads", "github", "history"])

    def test_github_only_without_an_org_is_rejected(self):
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            self._run("--only", "github")

    def test_no_target_and_no_github_is_rejected(self):
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            self._run("-p", "passive")

    def test_wildcard_only_scope_accepts_the_domain_as_a_seed(self):
        scope = Path(self.tmp.name) / "scope.txt"
        scope.write_text("*.example.com\n")
        code, output = self._run("example.com", "-y", "--scope", str(scope))
        self.assertEqual(code, 0, output)
        self.assertIn("never probed", output)
        run_dir, s = self._latest()
        self.assertNotIn("example.com", [h["name"] for h in s["hosts"]])
        self.assertIn("www.example.com", [h["name"] for h in s["hosts"]])
        probed = (run_dir / "probe_candidates.txt").read_text().split()
        self.assertTrue(probed and "example.com" not in probed)
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            self._run("other.org", "-y", "--scope", str(scope))

    def test_refuses_active_run_without_authorisation(self):
        code, output = self._run("example.com")
        self.assertEqual(code, 1)
        self.assertIn("--authorized", output)
        self.assertFalse(self.out.exists())

    def test_bad_input_is_rejected(self):
        for argv in (["-oX"], ["example.com", "--skip", "nope"], ["example.com", "-H", "bad header\r\nX: y"],
                     ["example.com", "--scope", "/nonexistent"], ["example.com", "-x", "example.com"]):
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                self._run(*argv)


class InstallTests(unittest.TestCase):
    def test_data_directory_comes_from_the_environment(self):
        with mock.patch.dict(os.environ, {"RECONWATCH_DATA": "/srv/recon"}):
            self.assertEqual(cli.build_parser().parse_args([]).output, "/srv/recon")
            self.assertEqual(cli.build_parser().parse_args(["-o", "here"]).output, "here")
        with mock.patch.dict(os.environ, {"RECONWATCH_DATA": ""}):
            self.assertEqual(cli.build_parser().parse_args([]).output, "data")

    def test_install_sh_sets_up_a_command_that_runs_from_anywhere(self):
        import subprocess
        repo = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as home:
            env = {"HOME": home, "XDG_CONFIG_HOME": home + "/.config", "PATH": "/usr/bin:/bin"}

            def install(*flags):
                return subprocess.run(["bash", str(repo / "install.sh"), *flags], env=env, cwd=home,
                                      capture_output=True, text=True, timeout=60)
            # What an earlier version left in the home directory.
            mark = "# added by reconwatch install.sh"
            old = Path(home, ".local/bin/reconwatch")
            old.parent.mkdir(parents=True)
            old.write_text(f"#!/usr/bin/env bash\n{mark}\n")
            Path(home, ".bashrc").write_text(f'alias ll="ls -l"\nexport PATH="$PATH:$HOME/go/bin"  {mark}\n')

            prefix = Path(home, "opt")
            install = functools.partial(install, "--prefix", str(prefix))
            self.assertEqual(install("--command").returncode, 0)
            self.assertEqual(install("--command").returncode, 0)        # a second run changes nothing
            launcher = prefix / "bin/reconwatch"
            # Nothing is installed in the home directory, and the old install is gone.
            self.assertFalse(old.exists())
            self.assertEqual(Path(home, ".bashrc").read_text(), 'alias ll="ls -l"\n')
            self.assertEqual(sorted(p.name for p in Path(home).iterdir()), [".bashrc", ".local", "opt"])
            self.assertIn(f'export PATH="$PATH":{prefix}/bin', launcher.read_text())

            # From another folder: the code is found, and data stays with the project.
            show = "import os; print(os.environ['RECONWATCH_DATA'])"
            for cmd, want in ((["--version"], "reconwatch "), (["-h"], "--profile")):
                out = subprocess.run([str(launcher), *cmd], env=env, cwd=home, capture_output=True, text=True, timeout=60)
                self.assertEqual(out.returncode, 0, out.stderr)
                self.assertIn(want, out.stdout)
            text = launcher.read_text()
            self.assertIn('RECONWATCH_DATA="${RECONWATCH_DATA:-$REPO/data}"', text)
            probe = text.replace('exec python3 -m reconwatch "$@"', f'exec python3 -c "{show}"')
            Path(home, "probe").write_text(probe)
            out = subprocess.run(["bash", str(Path(home, "probe"))], env=env, cwd=home, capture_output=True, text=True)
            self.assertEqual(out.stdout.strip(), str(repo / "data"))

            # A command that someone else installed is left alone.
            launcher.write_text("#!/bin/sh\necho other\n")
            self.assertIn("leaving it alone", install("--command").stdout)
            self.assertEqual(launcher.read_text(), "#!/bin/sh\necho other\n")
            self.assertEqual(install("--uninstall").returncode, 0)
            self.assertTrue(launcher.exists())

            # --uninstall removes our own command and the tools the manifest lists, nothing else.
            launcher.unlink()
            self.assertEqual(install("--command").returncode, 0)
            (prefix / "bin/tlsx").write_text("built here")
            (prefix / "bin/other").write_text("not ours")
            (prefix / "share/reconwatch").mkdir(parents=True)
            (prefix / "share/reconwatch/tools").write_text("tlsx\n../etc/passwd\n")
            self.assertEqual(install("--uninstall").returncode, 0)
            self.assertEqual([p.name for p in (prefix / "bin").iterdir()], ["other"])
            self.assertFalse((prefix / "share/reconwatch").exists())


if __name__ == "__main__":
    unittest.main()
