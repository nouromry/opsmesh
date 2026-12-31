"""The gateway's state on disk: SQLite in the data directory (a PersistentVolume on Kubernetes, a
named volume in docker compose), next to the decision log.

    approvals   every approval, its status and the stored request (the confirm token is cleared
                once the approval is final)
    dry_runs    the dry-runs the gateway relayed, by confirm-token hash, until they expire
    counters    budgets and blast radius: (kind, key) -> value, and when it last changed
    state       incidents   who started each incident (separation of duties), and when
    state       small values: the kill switch's API mode, the audit head, policy settings

The decision log stays the record of what happened, and the counters are still rebuilt from it on
start: the gateway compares both and raises an alert if they disagree (gateway/app.py).

Writes go straight to disk (WAL, synchronous=FULL): an approval is never "approved" only in memory.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS approvals (
    id          TEXT PRIMARY KEY,
    status      TEXT NOT NULL,
    incident_id TEXT,
    created_at  REAL NOT NULL,
    data        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS approvals_status ON approvals (status);
CREATE TABLE IF NOT EXISTS dry_runs (
    token_hash TEXT PRIMARY KEY,
    expires_at REAL NOT NULL,
    data       TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS counters (
    kind       TEXT NOT NULL,
    key        TEXT NOT NULL,
    value      REAL NOT NULL,
    updated_at REAL NOT NULL,
    PRIMARY KEY (kind, key)
);
CREATE TABLE IF NOT EXISTS incidents (
    id         TEXT PRIMARY KEY,
    started_by TEXT,
    started_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS reports (
    incident_id TEXT PRIMARY KEY,
    status      TEXT NOT NULL,
    finished_at REAL NOT NULL,
    data        TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS state (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def _dump(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), sort_keys=True, default=str)


class Store:
    def __init__(self, path: Path | None):
        """path None: in memory (tests that do not restart)."""
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self.db = sqlite3.connect(str(path) if path else ":memory:", isolation_level=None, check_same_thread=False)
        if path is not None:
            self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript(SCHEMA)

    def close(self) -> None:
        self.db.close()

    # ----- approvals -----

    def put_approval(self, approval_id: str, status: str, incident_id: str | None, created_at: float,
                     data: dict[str, Any]) -> None:
        self.db.execute("INSERT OR REPLACE INTO approvals (id, status, incident_id, created_at, data) VALUES (?,?,?,?,?)",
                        (approval_id, status, incident_id, created_at, _dump(data)))

    def transition(self, approval_id: str, before: str, after: str, data: dict[str, Any]) -> bool:
        """Moves an approval from `before` to `after` only if it is still in `before`: one winner."""
        cur = self.db.execute("UPDATE approvals SET status=?, data=? WHERE id=? AND status=?",
                              (after, _dump(data), approval_id, before))
        return cur.rowcount == 1

    def approvals(self, since: float) -> Iterator[dict[str, Any]]:
        """Every approval that is not final, and the final ones created after `since`."""
        rows = self.db.execute(
            "SELECT data FROM approvals WHERE status IN ('pending','executing') OR created_at >= ? ORDER BY created_at",
            (since,))
        for (data,) in rows:
            yield json.loads(data)

    # ----- dry-runs -----

    def put_dry_run(self, token_hash: str, expires_at: float, data: dict[str, Any], now: float) -> None:
        self.db.execute("DELETE FROM dry_runs WHERE expires_at <= ?", (now,))
        self.db.execute("INSERT OR REPLACE INTO dry_runs (token_hash, expires_at, data) VALUES (?,?,?)",
                        (token_hash, expires_at, _dump(data)))

    def dry_run(self, token_hash: str) -> dict[str, Any] | None:
        row = self.db.execute("SELECT data FROM dry_runs WHERE token_hash=?", (token_hash,)).fetchone()
        return json.loads(row[0]) if row else None

    # ----- counters -----

    def put_counter(self, kind: str, key: str, value: float, now: float) -> None:
        self.db.execute("INSERT OR REPLACE INTO counters (kind, key, value, updated_at) VALUES (?,?,?,?)",
                        (kind, key, value, now))

    def counters(self, since: float) -> list[tuple[str, str, float]]:
        return list(self.db.execute("SELECT kind, key, value FROM counters WHERE updated_at >= ?", (since,)))

    # ----- incidents -----

    def incident_started(self, incident_id: str, human: str, now: float) -> None:
        """The first human to message the commander for this incident started it; later ones do not count."""
        self.db.execute("INSERT OR IGNORE INTO incidents (id, started_by, started_at) VALUES (?,?,?)",
                        (incident_id, human, now))

    def started_by(self, incident_id: str | None) -> str | None:
        if not incident_id:
            return None
        row = self.db.execute("SELECT started_by FROM incidents WHERE id=?", (incident_id,)).fetchone()
        return row[0] if row else None

    def incidents(self, since: float) -> list[dict[str, Any]]:
        rows = self.db.execute("SELECT id, started_by, started_at FROM incidents WHERE started_at>=? "
                               "ORDER BY started_at DESC", (since,)).fetchall()
        return [{"id": r[0], "started_by": r[1], "started_at": r[2]} for r in rows]

    # ----- incident reports (what the commander answered; shown by the dashboard, never used for a decision) -----

    def put_report(self, incident_id: str, status: str, data: dict[str, Any], now: float) -> None:
        self.db.execute("INSERT OR REPLACE INTO reports (incident_id, status, finished_at, data) VALUES (?,?,?,?)",
                        (incident_id, status, now, _dump(data)))

    def report(self, incident_id: str) -> dict[str, Any] | None:
        row = self.db.execute("SELECT status, finished_at, data FROM reports WHERE incident_id=?",
                              (incident_id,)).fetchone()
        return {"status": row[0], "finished_at": row[1], **json.loads(row[2])} if row else None

    # ----- small values -----

    def get(self, key: str) -> Any:
        row = self.db.execute("SELECT value FROM state WHERE key=?", (key,)).fetchone()
        return json.loads(row[0]) if row else None

    def set(self, key: str, value: Any) -> None:
        self.db.execute("INSERT OR REPLACE INTO state (key, value) VALUES (?,?)", (key, _dump(value)))
