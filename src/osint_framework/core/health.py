"""Persistent provider outcome summaries, without queries, credentials or raw errors."""

import time
from contextlib import closing
from pathlib import Path

from .database import connect


class SourceHealth:
    def __init__(self, state):
        self.path = Path(state) / "source-health.sqlite3"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(connect(self.path)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS provider_health (
                source TEXT PRIMARY KEY,status TEXT NOT NULL,at DOUBLE PRECISION NOT NULL,
                successes INTEGER NOT NULL,failures INTEGER NOT NULL,consecutive INTEGER NOT NULL,
                blocked_until DOUBLE PRECISION NOT NULL,elapsed_ms INTEGER NOT NULL)""")
            db.execute("CREATE TABLE IF NOT EXISTS provider_success (source TEXT PRIMARY KEY, at DOUBLE PRECISION NOT NULL)")

    def record(self, source, status, elapsed_ms=0, *, now=None):
        if status not in {"ok", "empty", "error", "rate_limited"}:
            return
        now = time.time() if now is None else now
        with closing(connect(self.path, named_rows=True)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute("SELECT * FROM provider_health WHERE source=?", (source,)).fetchone()
            good = status in {"ok", "empty"}
            successes = (prior["successes"] if prior else 0) + int(good)
            failures = (prior["failures"] if prior else 0) + int(not good)
            consecutive = 0 if good else (prior["consecutive"] if prior else 0) + 1
            blocked = now + 900 if consecutive >= 3 else 0
            db.execute("""INSERT INTO provider_health VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(source) DO UPDATE SET
                status=excluded.status,at=excluded.at,successes=excluded.successes,failures=excluded.failures,
                consecutive=excluded.consecutive,blocked_until=excluded.blocked_until,elapsed_ms=excluded.elapsed_ms""",
                (source, status, now, successes, failures, consecutive, blocked, elapsed_ms))
            if good:
                db.execute("INSERT INTO provider_success VALUES(?,?) ON CONFLICT(source) DO UPDATE SET at=excluded.at", (source, now))

    def snapshot(self, *, now=None):
        now = time.time() if now is None else now
        with closing(connect(self.path, named_rows=True)) as db:
            rows = [dict(row) for row in db.execute("SELECT * FROM provider_health ORDER BY source")]
            successes = dict(db.execute("SELECT source,at FROM provider_success").fetchall())
        return {row["source"]: {**row, "paused": row["blocked_until"] > now,
                               "last_success_at": successes.get(row["source"]),
                               "stale": now - row["at"] > 86400} for row in rows}
