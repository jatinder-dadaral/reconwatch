"""Files for other tools: a Burp Suite scope and CSV tables of each run."""

from __future__ import annotations

import csv
import json
import re
from pathlib import Path

from .scope import Scope


def burp_scope(scope: Scope) -> dict:
    """The scope as Burp's "Target > Scope > Load" JSON (advanced mode).
    Names become anchored regular expressions; Burp takes networks as they are."""
    def rules(group) -> list[dict]:
        out = []
        for name in group.names:
            if name.startswith("*."):
                host = r"^.+\." + re.escape(name[2:]) + "$"
            else:
                host = "^" + re.escape(name) + "$"
            out.append({"enabled": True, "host": host, "protocol": "any"})
        for net in group.networks:
            host = str(net.network_address) if net.num_addresses == 1 else str(net)
            out.append({"enabled": True, "host": host, "protocol": "any"})
        return out
    return {"target": {"scope": {"advanced_mode": True, "include": rules(scope.includes),
                                 "exclude": rules(scope.excludes)}}}


def _cell(value) -> str:
    """Scan data is attacker-controlled: a cell that starts like a formula
    would run when the CSV is opened in a spreadsheet, so it is defused."""
    if isinstance(value, (list, tuple, set)):
        value = ", ".join(str(v) for v in value)
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def _csv(path: Path, headers: list[str], rows: list[list]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(headers)
        writer.writerows([_cell(c) for c in row] for row in rows)


def write_exports(outdir: Path, s: dict, scope: Scope) -> Path:
    out = outdir / "export"
    out.mkdir(exist_ok=True)
    (out / "burp_scope.json").write_text(json.dumps(burp_scope(scope), indent=2) + "\n")
    _csv(out / "hosts.csv", ["name", "ips", "cname", "cdn", "wildcard", "sources", "first_seen"],
         [[h["name"], h["ips"], h["cname"], h["cdn"], h["wildcard"], h["sources"], h.get("first_seen", "")]
          for h in s["hosts"]])
    _csv(out / "services.csv", ["url", "status", "title", "server", "technologies", "ip", "cdn", "first_seen"],
         [[h["url"], h["status"], h["title"], h["webserver"], list(dict.fromkeys(h["tech"] + h["whatweb"])), h["ip"],
           h["cdn"], h.get("first_seen", "")] for h in s["live"]])
    _csv(out / "ports.csv", ["ip", "port", "protocol", "service", "product", "version", "first_seen"],
         [[p["ip"], p["port"], p["proto"], p["service"], p["product"], p["version"], p.get("first_seen", "")]
          for p in s["ports"]])
    _csv(out / "endpoints.csv", ["endpoint", "tags", "example", "status", "sources"],
         [[u["shape"], u["tags"], u["example"], u.get("status", ""), u["sources"]] for u in s["urls"]])
    _csv(out / "findings.csv", ["severity", "name", "matched_at", "template", "reviewed"],
         [[f["severity"], f["name"], f["matched_at"], f["template"], f.get("reviewed", False)] for f in s["findings"]])
    return out
