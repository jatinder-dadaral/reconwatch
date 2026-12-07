#!/usr/bin/env bash
# Starts a throwaway, deliberately misconfigured web server on 127.0.0.1:8765
# so the pipeline has something safe to find. Stop it with Ctrl-C.
set -euo pipefail
site="$(mktemp -d)"
trap 'rm -rf "$site"' EXIT
mkdir -p "$site/.git"
cat > "$site/index.html" <<'HTML'
<html><head><title>Staging Admin Login</title></head>
<body><form><input name="user"><input type="password" name="pass"></form>
<a href="/search?q=test">Search</a>
<script src="/static/app.js?v=3"></script></body></html>
HTML
# A front-end bundle with internal routes and AWS's documented example key ID.
mkdir -p "$site/static"
cat > "$site/static/app.js" <<'JS'
const api = "/api/v1/users";
fetch("/internal/admin/export?format=csv&user_id=1");
const awsKey = "AKIAIOSFODNN7EXAMPLE";
JS
printf '[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n\turl = https://example.invalid/lab.git\n' > "$site/.git/config"
printf 'ref: refs/heads/main\n' > "$site/.git/HEAD"
printf 'DB_PASSWORD=labonly\nAPP_KEY=base64:labonly\n' > "$site/.env"
# Static files plus one dynamic page: /search shows `q` and reacts to a
# parameter no link mentions (`debug`), which parameter discovery should find.
cat > "$site/../lab-server-$$.py" <<'PY'
import sys
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from html import escape

class Lab(SimpleHTTPRequestHandler):
    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path != "/search":
            return super().do_GET()
        query = parse_qs(parts.query)
        body = "<html><body><h1>Search</h1><p>Results for: " + escape(query.get("q", [""])[0]) + "</p>"
        if "debug" in query:
            body += "<pre>debug: " + escape(query["debug"][0]) + " db=lab-only</pre>"
        data = (body + "</body></html>").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

ThreadingHTTPServer(("127.0.0.1", 8765), Lab).serve_forever()
PY
trap 'rm -rf "$site" "$site/../lab-server-$$.py"' EXIT
echo "Lab running at http://127.0.0.1:8765 (exposed .env and .git/config, a key in app.js, a hidden parameter"
echo "on /search). Ctrl-C to stop."
cd "$site" && python3 "$site/../lab-server-$$.py"
