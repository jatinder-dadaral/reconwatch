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
echo "Lab running at http://127.0.0.1:8765 (exposed .env and .git/config, a key in app.js). Ctrl-C to stop."
cd "$site" && python3 -m http.server 8765 --bind 127.0.0.1
