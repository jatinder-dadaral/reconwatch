"""SQLite state: every asset ever seen for a workspace, and when.

One generic table keeps the schema small. `kind` is one of:
host, port, http, tech, url, path, finding, whois, plus nmap_scanned and
ffuf_fuzzed, which remember what the capped stages have already covered. An asset whose `first_run` equals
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
            if track and any(old.get(f) != data.get(f) for f in track):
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

    def last_runs(self, kind: str) -> dict[str, int]:
        """key -> the last run that recorded it. Used to order capped stages so
        that what was never covered goes first and the rest rotates."""
        return dict(self.conn.execute("SELECT key, last_run FROM assets WHERE kind = ?", (kind,)).fetchall())

    def first_runs(self, kind: str) -> dict[str, int]:
        return dict(self.conn.execute("SELECT key, first_run FROM assets WHERE kind = ?", (kind,)).fetchall())

    def count(self, kind: str) -> int:
        return self.conn.execute("SELECT COUNT(*) FROM assets WHERE kind = ?", (kind,)).fetchone()[0]

    def close(self) -> None:
        self.conn.close()
