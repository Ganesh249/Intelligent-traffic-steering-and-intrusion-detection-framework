"""SQLite persistence for runs, steering decisions and endpoint utilisation samples."""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at  TEXT NOT NULL,
    strategy    TEXT NOT NULL,
    seed        INTEGER,
    kind        TEXT NOT NULL,            -- 'live' | 'offline'
    status      TEXT NOT NULL,            -- 'running' | 'finished' | 'stopped'
    metrics     TEXT
);
CREATE TABLE IF NOT EXISTS decisions (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id        INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    flow_id       INTEGER,
    ts            REAL,
    traffic_type  TEXT,
    label         TEXT,
    pred_label    TEXT,
    threat_prob   REAL,
    rule_score    REAL,
    rule_hits     TEXT,
    rate_anomaly  REAL,
    risk          REAL,
    band          TEXT,
    endpoint      TEXT,
    endpoint_kind TEXT,
    reason        TEXT,
    load_before   REAL,
    queue_before  INTEGER,
    dropped       INTEGER,
    latency       REAL
);
CREATE INDEX IF NOT EXISTS idx_decisions_run  ON decisions(run_id, id);
CREATE INDEX IF NOT EXISTS idx_decisions_band ON decisions(run_id, band);
CREATE TABLE IF NOT EXISTS samples (
    run_id    INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    t         REAL NOT NULL,
    endpoint  TEXT NOT NULL,
    occupancy REAL,
    busy      REAL
);
CREATE INDEX IF NOT EXISTS idx_samples_run ON samples(run_id, t);
"""

DECISION_COLUMNS = [
    "flow_id", "ts", "traffic_type", "label", "pred_label", "threat_prob", "rule_score",
    "rule_hits", "rate_anomaly", "risk", "band", "endpoint", "endpoint_kind", "reason",
    "load_before", "queue_before", "dropped", "latency",
]


class Database:
    """Thin, thread-safe wrapper around a SQLite file (the live session writes from a worker thread)."""

    def __init__(self, path: str | Path):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON")
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    # ------------------------------------------------------------------ runs
    def new_run(self, strategy: str, seed: int | None, kind: str = "live") -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO runs(created_at, strategy, seed, kind, status) VALUES (?,?,?,?,?)",
                (datetime.now(timezone.utc).isoformat(timespec="seconds"), strategy, seed, kind, "running"),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def finish_run(self, run_id: int, status: str, metrics: dict | None = None) -> None:
        with self._lock:
            self._conn.execute("UPDATE runs SET status=?, metrics=? WHERE id=?",
                               (status, json.dumps(metrics) if metrics else None, run_id))
            self._conn.commit()

    def runs(self, limit: int = 20) -> list[dict]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM runs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["metrics"] = json.loads(d["metrics"]) if d["metrics"] else None
            out.append(d)
        return out

    # ------------------------------------------------------------------ decisions / samples
    def insert_decisions(self, run_id: int, rows: list[dict]) -> None:
        if not rows:
            return
        data = [(run_id, *[int(r[c]) if c == "dropped" else r.get(c) for c in DECISION_COLUMNS]) for r in rows]
        sql = (f"INSERT INTO decisions(run_id, {', '.join(DECISION_COLUMNS)}) "
               f"VALUES ({', '.join('?' * (len(DECISION_COLUMNS) + 1))})")
        with self._lock:
            self._conn.executemany(sql, data)
            self._conn.commit()

    def insert_samples(self, run_id: int, buckets: list[dict]) -> None:
        data = [(run_id, b["t"], ep, b["occ"][ep], b["busy"][ep]) for b in buckets for ep in b["occ"]]
        if not data:
            return
        with self._lock:
            self._conn.executemany(
                "INSERT INTO samples(run_id, t, endpoint, occupancy, busy) VALUES (?,?,?,?,?)", data)
            self._conn.commit()

    def decisions(self, run_id: int | None = None, limit: int = 100, offset: int = 0,
                  band: str | None = None, endpoint: str | None = None,
                  attacks_only: bool = False) -> list[dict]:
        where, args = [], []
        if run_id is None:
            with self._lock:
                row = self._conn.execute("SELECT MAX(id) AS m FROM runs").fetchone()
            run_id = row["m"]
            if run_id is None:
                return []
        where.append("run_id = ?"); args.append(run_id)
        if band:
            where.append("band = ?"); args.append(band.upper())
        if endpoint:
            where.append("endpoint = ?"); args.append(endpoint)
        if attacks_only:
            where.append("label != 'benign'")
        sql = f"SELECT * FROM decisions WHERE {' AND '.join(where)} ORDER BY id DESC LIMIT ? OFFSET ?"
        with self._lock:
            rows = self._conn.execute(sql, (*args, int(limit), int(offset))).fetchall()
        return [dict(r) for r in rows]

    def count_decisions(self, run_id: int) -> int:
        with self._lock:
            return int(self._conn.execute("SELECT COUNT(*) FROM decisions WHERE run_id=?", (run_id,)).fetchone()[0])

    def close(self) -> None:
        with self._lock:
            self._conn.close()
