"""SQLite state: every asset ever seen for a workspace, and when.

One generic table keeps the schema small. `kind` is one of:
host, port, http, tech, url, path, finding, attention, js, js_endpoint,
secret, whois; plus nmap_scanned and ffuf_fuzzed, which remember what the
capped stages have already covered, and _done, which remembers the last run
in which a stage completed. An asset whose `first_run` equals
the current run is new; that is the whole diffing mechanism.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started TEXT NOT NULL,
    finished TEXT,
    targets TEXT NOT NULL,
    profile TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS assets (
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    data TEXT NOT NULL,
    first_run INTEGER NOT NULL,
    last_run INTEGER NOT NULL,
    changed_run INTEGER,
    previous TEXT,
    PRIMARY KEY (kind, key)
);
CREATE INDEX IF NOT EXISTS assets_first ON assets (first_run, kind);
CREATE TABLE IF NOT EXISTS events (
    run_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    event TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS events_run ON events (run_id);
"""


class DB:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(path)
        self.conn.executescript(SCHEMA)

    def start_run(self, started: str, targets: list[str], profile: str) -> int:
        cur = self.conn.execute("INSERT INTO runs (started, targets, profile) VALUES (?, ?, ?)",
                                (started, json.dumps(targets), profile))
        self.conn.commit()
        return cur.lastrowid

    def finish_run(self, run_id: int, finished: str) -> None:
        self.conn.execute("UPDATE runs SET finished = ? WHERE id = ?", (finished, run_id))
        self.conn.commit()

    def is_first_run(self, run_id: int) -> bool:
        return self.conn.execute("SELECT COUNT(*) FROM runs WHERE id < ?", (run_id,)).fetchone()[0] == 0

    def upsert(self, run_id: int, kind: str, items: dict[str, dict],
               track: tuple[str, ...] = ()) -> None:
        """Insert or refresh assets. If any `track` field differs from the
        stored value, the old data is kept in `previous` and the asset is
        marked as changed in this run."""
        cur = self.conn.cursor()
        for key, data in items.items():
            row = cur.execute("SELECT data FROM assets WHERE kind = ? AND key = ?", (kind, key)).fetchone()
            blob = json.dumps(data, sort_keys=True)
            if row is None:
                cur.execute("INSERT INTO assets (kind, key, data, first_run, last_run) VALUES (?, ?, ?, ?, ?)",
                            (kind, key, blob, run_id, run_id))
                continue
            old = json.loads(row[0])
            # A field the stored row does not have yet (written by an older
            # version) is not a change.
            if track and any(f in old and old[f] != data.get(f) for f in track):
                cur.execute("UPDATE assets SET data = ?, last_run = ?, changed_run = ?, previous = ? "
                            "WHERE kind = ? AND key = ?", (blob, run_id, run_id, row[0], kind, key))
            else:
                cur.execute("UPDATE assets SET data = ?, last_run = ? WHERE kind = ? AND key = ?",
                            (blob, run_id, kind, key))
        self.conn.commit()

    def new(self, run_id: int, kind: str) -> list[tuple[str, dict]]:
        rows = self.conn.execute("SELECT key, data FROM assets WHERE kind = ? AND first_run = ? ORDER BY key",
                                 (kind, run_id)).fetchall()
        return [(k, json.loads(d)) for k, d in rows]

    def changed(self, run_id: int, kind: str) -> list[tuple[str, dict, dict]]:
        rows = self.conn.execute("SELECT key, data, previous FROM assets WHERE kind = ? AND changed_run = ? "
                                 "AND first_run < ? ORDER BY key", (kind, run_id, run_id)).fetchall()
        return [(k, json.loads(d), json.loads(p)) for k, d, p in rows]

    def mark_done(self, run_id: int, name: str) -> int:
        """Record that `name` completed in this run. Returns the last earlier
        run that completed it, or 0 if this is the first: the baseline that
        "gone" and first-time diffs are measured against."""
        row = self.conn.execute("SELECT last_run, data FROM assets WHERE kind = '_done' AND key = ?",
                                (name,)).fetchone()
        if row and row[0] == run_id:       # a resumed run completing the stage again
            return json.loads(row[1]).get("since", 0)
        since = row[0] if row else 0
        self.upsert(run_id, "_done", {name: {"since": since}})
        return since

    def not_seen(self, run_id: int, kind: str, since: int) -> list[tuple[str, dict, int]]:
        """Assets seen in run `since` or later but not in this run: (key, data, last_run)."""
        rows = self.conn.execute("SELECT key, data, last_run FROM assets WHERE kind = ? AND last_run < ? "
                                 "AND last_run >= ? ORDER BY key", (kind, run_id, since)).fetchall()
        return [(k, json.loads(d), last) for k, d, last in rows]

    def last_runs(self, kind: str, before: int = 0) -> dict[str, int]:
        """key -> the last run that recorded it. Used to order capped stages so
        that what was never covered goes first and the rest rotates. `before`
        leaves out what run `before` itself recorded, so a resumed run makes
        the same choices as its first attempt."""
        return dict(self.conn.execute("SELECT key, last_run FROM assets WHERE kind = ? AND (? = 0 OR last_run < ?)",
                                      (kind, before, before)).fetchall())

    def run_info(self, run_id: int) -> dict | None:
        row = self.conn.execute("SELECT started, targets, profile FROM runs WHERE id = ?", (run_id,)).fetchone()
        return {"started": row[0], "targets": json.loads(row[1]), "profile": row[2]} if row else None

    def data(self, kind: str) -> dict[str, dict]:
        """key -> stored data for every asset of a kind."""
        return {k: json.loads(d) for k, d in
                self.conn.execute("SELECT key, data FROM assets WHERE kind = ?", (kind,)).fetchall()}

    def delete(self, kind: str, keys: list[str]) -> None:
        self.conn.executemany("DELETE FROM assets WHERE kind = ? AND key = ?", [(kind, k) for k in keys])
        self.conn.commit()

    def last_run_id(self) -> int:
        return self.conn.execute("SELECT COALESCE(MAX(id), 0) FROM runs").fetchone()[0]

    def first_seen(self, kind: str) -> dict[str, str]:
        """key -> date of the run that first recorded it."""
        return {k: (started or "")[:10] for k, started in self.conn.execute(
            "SELECT a.key, r.started FROM assets a JOIN runs r ON r.id = a.first_run WHERE a.kind = ?", (kind,))}

    # The assets table keeps one previous state per asset. The events table
    # keeps every change ever reported, which is what a timeline needs.
    def add_events(self, run_id: int, rows: list[tuple[str, str, str, str]]) -> None:
        """rows: (kind, key, event, detail), event being new, changed or gone."""
        self.conn.execute("DELETE FROM events WHERE run_id = ?", (run_id,))
        self.conn.executemany("INSERT INTO events (run_id, kind, key, event, detail) VALUES (?, ?, ?, ?, ?)",
                              [(run_id, *row) for row in rows])
        self.conn.commit()

    def timeline(self, limit: int = 20) -> list[dict]:
        """The most recent runs, newest first, with how many events each produced."""
        runs = self.conn.execute("SELECT id, started, profile FROM runs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        counts: dict[int, dict[str, int]] = {}
        for run_id, event, n in self.conn.execute("SELECT run_id, event, COUNT(*) FROM events GROUP BY run_id, event"):
            counts.setdefault(run_id, {})[event] = n
        return [{"run": i, "started": started, "profile": profile, **{e: counts.get(i, {}).get(e, 0)
                                                                      for e in ("new", "changed", "gone")}}
                for i, started, profile in runs]

    def events(self, limit: int = 300) -> list[dict]:
        rows = self.conn.execute(
            "SELECT e.run_id, r.started, e.kind, e.key, e.event, e.detail FROM events e JOIN runs r ON r.id = e.run_id "
            "ORDER BY e.run_id DESC, e.rowid LIMIT ?", (limit,)).fetchall()
        return [{"run": run, "date": (started or "")[:10], "kind": kind, "key": key, "event": event, "detail": detail}
                for run, started, kind, key, event, detail in rows]

    def first_runs(self, kind: str) -> dict[str, int]:
        return dict(self.conn.execute("SELECT key, first_run FROM assets WHERE kind = ?", (kind,)).fetchall())

    def count(self, kind: str) -> int:
        return self.conn.execute("SELECT COUNT(*) FROM assets WHERE kind = ?", (kind,)).fetchone()[0]

    def close(self) -> None:
        self.conn.close()
