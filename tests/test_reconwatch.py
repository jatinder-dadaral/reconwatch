"""Tests. Run from the project root with:  python3 -m unittest discover -s tests -v

The end-to-end tests put small fake versions of every external tool first on
PATH, so the suite needs no network access and none of the real tools.
"""

import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from reconwatch import active, cli, discovery, report, runner  # noqa: E402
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
elif name == "dnsgen":
    print("staging-api.example.com\nwildcard-hit.example.com\nwww.example.com\nperm.not-the-target.org")
elif name == "massdns":
    with open(arg("-w"), "w") as fh:
        for c in lines(a[-1]):
            fh.write(f"{c}. A {'10.9.9.9' if c.startswith('wildcard') else '10.0.0.7'}\n")
elif name == "dnsx":
    with open(arg("-o"), "w") as fh:
        if "-ptr" in a:
            for ip in lines(arg("-l")):
                fh.write(json.dumps({"host": ip, "ptr": ["mail.example.net."]}) + "\n")
        else:
            for h in lines(arg("-l")):
                if h.startswith("dead."):
                    continue
                rec = {"host": h, "a": ["10.9.9.9" if h.startswith("wild") else "10.0.0.5"]}
                if h.startswith("new.") and os.environ.get("FAKE_NEW_IP"):
                    rec["a"] = ["10.0.0.6"]
                if h.startswith("dangling."):
                    rec = {"host": h, "cname": ["gone.herokuapp.com."]}
                fh.write(json.dumps(rec) + "\n")
elif name == "nmap":
    ips = lines(arg("-iL"))
    xml = '<?xml version="1.0"?><nmaprun>'
    for ip in ips:
        xml += (f'<host><address addr="{ip}" addrtype="ipv4"/><ports>'
                '<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.0"/></port>'
                '<port protocol="tcp" portid="8080"><state state="open"/><service name="http-proxy"/></port>'
                '<port protocol="tcp" portid="25"><state state="filtered"/></port></ports></host>')
    open(arg("-oX"), "w").write(xml + '<host><address addr="10.0.0.99" addrtype="ipv4"/><ports><port protocol="tcp" portid="1')
elif name == "httpx-toolkit":
    with open(arg("-o"), "w") as fh:
        for i, h in enumerate(lines(arg("-l")) + ["evil.not-the-target.org"]):
            rec = {"input": h, "url": "https://" + h, "status_code": 403 if "admin" in h else 200,
                   "title": "<script>alert(1)</script>", "webserver": "nginx", "tech": ["Nginx", "PHP"],
                   "host_ip": "10.0.0.5"}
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
    open(arg("-o"), "w").write("".join(u.rstrip("/") + "/admin/login\n" for u in lines(arg("-list"))[:1]))
elif name == "ffuf":
    base = arg("-u").replace("/FUZZ", "")
    json.dump({"results": [{"url": base + "/.env", "status": 200, "length": 10, "words": 2}]}, open(arg("-o"), "w"))
elif name == "nuclei":
    urls = lines(arg("-l"))
    def rec(tid, sev, at): return json.dumps({"template-id": tid, "matched-at": at, "host": at,
        "info": {"name": tid.replace("-", " "), "severity": sev, "tags": "exposure", "description": "<b>desc</b>"}}) + "\n"
    open(arg("-o"), "w").write(rec("low-thing", "low", urls[0]) + rec("git-config", "medium", urls[0] + "/.git/config") * 2
                               + rec("exposed-env", "critical", urls[0] + "/.env") + rec("x", "high", "https://evil.not-the-target.org/"))
'''
FAKE_NAMES = ["whois", "subfinder", "assetfinder", "amass", "dnsgen", "massdns", "dnsx", "nmap",
              "httpx-toolkit", "whatweb", "gau", "katana", "ffuf", "nuclei"]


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


class ParserTests(unittest.TestCase):
    def test_auth_tag_needs_a_whole_word(self):
        tags = lambda path: active.classify_url("https://a.example.com" + path)[1]
        for path in ("/login", "/account/sign-in.php", "/oauth2/authorize", "/sso/start", "/password-reset", "/auth/"):
            self.assertIn("auth", tags(path), path)
        for path in ("/job/Sales-Associate", "/presets", "/author/bob", "/blog/unforgotten"):
            self.assertNotIn("auth", tags(path), path)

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

    def test_massdns_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "m.txt"
            f.write_text("a.example.com. A 10.0.0.1\nb.example.com. CNAME x.cdn.net.\ngarbage\n")
            self.assertEqual(discovery.parse_massdns(f), {"a.example.com": {"10.0.0.1"}, "b.example.com": {"cname"}})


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
                                      "crt.example.com", "staging-api.example.com", "wild1.example.com"})
        # a single-source name that only matches wildcard DNS is listed but never probed
        self.assertTrue(names["wild1.example.com"]["wildcard"])
        self.assertFalse(names["www.example.com"]["wildcard"])
        self.assertEqual(names["www.example.com"]["sources"], ["assetfinder", "subfinder"])
        self.assertEqual(names["staging-api.example.com"]["sources"], ["dnsgen"])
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
        # nuclei: sorted by severity, duplicates and out-of-scope matches dropped
        self.assertEqual([(f["severity"], f["template"]) for f in s["findings"]],
                         [("critical", "exposed-env"), ("medium", "git-config"), ("low", "low-thing")])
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
        # endpoints are listed best lead first, and "Associate" is not an auth page
        self.assertEqual(s["urls"][0]["tags"], ["lfi"])
        self.assertEqual(s["urls"][-1]["tags"], ["admin", "auth"])
        self.assertFalse(any("Associate" in k for k in shapes))
        self.assertFalse(any("not-the-target" in k or "logo.png" in k for k in shapes))
        self.assertEqual(s["counts"]["urls"], 6)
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
        page = (run_dir / "report.html").read_text()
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
        for tool in ("nmap", "httpx-toolkit", "whatweb", "katana", "ffuf", "nuclei", "massdns", "amass"):
            self.assertNotIn(f"/{tool} ", log)
        self.assertEqual((s["counts"]["live"], s["counts"]["open_ports"]), (0, 0))
        self.assertGreater(s["counts"]["interesting_urls"], 0)

    def test_excluded_host_never_reaches_active_tools(self):
        code, output = self._run("example.com", "-y", "-x", "admin.example.com")
        run_dir, s = self._latest()
        for f in ("hosts_all.txt", "probe_candidates.txt", "live_urls.txt"):
            self.assertNotIn("admin.example.com", (run_dir / f).read_text(), f)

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
        self.assertEqual(log.count("/httpx-toolkit "), 1)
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


if __name__ == "__main__":
    unittest.main()
