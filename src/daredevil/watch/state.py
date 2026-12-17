"""SQLite state for `watch`: incidents, an outbox of undelivered alerts, and run history.

One file, standard library only. Each row stores its pydantic model as JSON, plus the
columns needed to query it, so the schema stays small and the models stay the source of
truth. ``schema_version`` in ``meta`` lets a later release migrate.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any

from daredevil.watch.incidents import Alert, Incident

SCHEMA_VERSION = 1
SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    host_id TEXT NOT NULL,
    status TEXT NOT NULL,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS incidents_status ON incidents (status);
CREATE TABLE IF NOT EXISTS outbox (
    alert_id TEXT NOT NULL,
    sink TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    data TEXT NOT NULL,
    PRIMARY KEY (alert_id, sink)
);
CREATE TABLE IF NOT EXISTS runs (
    run_at TEXT PRIMARY KEY,
    data TEXT NOT NULL
);
"""


class StateStore:
    """Incidents, outbox and runs in one SQLite file (``:memory:`` for replays and tests)."""

    def __init__(self, path: Path | str) -> None:
        if isinstance(path, Path):
            path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(path))
        self._db.executescript(SCHEMA)
        found = self.get_meta("schema_version")
        if found is None:
            self.set_meta("schema_version", str(SCHEMA_VERSION))
        elif int(found) > SCHEMA_VERSION:
            raise RuntimeError(f"state schema {found} is newer than this Daredevil understands")

    def close(self) -> None:
        self._db.close()

    @contextmanager
    def transaction(self) -> Iterator[None]:
        with self._db:
            yield

    # --- meta -----------------------------------------------------------------------------

    def get_meta(self, key: str) -> str | None:
        row = self._db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return str(row[0]) if row else None

    def set_meta(self, key: str, value: str) -> None:
        with self._db:
            self._db.execute(
                "INSERT INTO meta (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )

    # --- incidents ------------------------------------------------------------------------

    def incidents(self, status: str | None = None) -> list[Incident]:
        if status is None:
            rows = self._db.execute("SELECT data FROM incidents ORDER BY incident_id")
        else:
            rows = self._db.execute(
                "SELECT data FROM incidents WHERE status = ? ORDER BY incident_id", (status,)
            )
        return [Incident.model_validate_json(r[0]) for r in rows]

    def recent_incidents(self, since: datetime) -> list[Incident]:
        """Open incidents plus those resolved since ``since`` (their findings stay known)."""
        return [
            i
            for i in self.incidents()
            if i.status == "open" or (i.resolved_at is not None and i.resolved_at >= since)
        ]

    def save_incidents(self, incidents: Iterable[Incident]) -> None:
        with self._db:
            self._db.executemany(
                "INSERT INTO incidents (incident_id, host_id, status, data) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(incident_id) DO UPDATE SET status = excluded.status, "
                "data = excluded.data",
                [(i.incident_id, i.host_id, i.status, i.model_dump_json()) for i in incidents],
            )

    # --- outbox ---------------------------------------------------------------------------

    def enqueue(self, alert: Alert, sinks: Iterable[str]) -> None:
        with self._db:
            self._db.executemany(
                "INSERT OR IGNORE INTO outbox (alert_id, sink, data) VALUES (?, ?, ?)",
                [(alert.alert_id, sink, alert.model_dump_json()) for sink in sinks],
            )

    def pending(self, sink: str) -> list[tuple[Alert, int]]:
        rows = self._db.execute(
            "SELECT data, attempts FROM outbox WHERE sink = ? ORDER BY rowid", (sink,)
        )
        return [(Alert.model_validate_json(r[0]), int(r[1])) for r in rows]

    def delivered(self, alert: Alert, sink: str) -> None:
        with self._db:
            self._db.execute(
                "DELETE FROM outbox WHERE alert_id = ? AND sink = ?", (alert.alert_id, sink)
            )

    def failed(self, alert: Alert, sink: str, error: str, max_attempts: int) -> bool:
        """Record a failed delivery. Returns True when the alert was dropped."""
        with self._db:
            self._db.execute(
                "UPDATE outbox SET attempts = attempts + 1, last_error = ? "
                "WHERE alert_id = ? AND sink = ?",
                (error[:500], alert.alert_id, sink),
            )
            row = self._db.execute(
                "SELECT attempts FROM outbox WHERE alert_id = ? AND sink = ?",
                (alert.alert_id, sink),
            ).fetchone()
            if row and int(row[0]) >= max_attempts:
                self._db.execute(
                    "DELETE FROM outbox WHERE alert_id = ? AND sink = ?", (alert.alert_id, sink)
                )
                return True
        return False

    def outbox_size(self) -> int:
        return int(self._db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0])

    # --- runs -----------------------------------------------------------------------------

    def record_run(self, run_at: datetime, data: dict[str, Any]) -> None:
        with self._db:
            self._db.execute(
                "INSERT OR REPLACE INTO runs (run_at, data) VALUES (?, ?)",
                (run_at.isoformat(), json.dumps(data, sort_keys=True, default=str)),
            )

    def runs(self, limit: int = 20) -> list[dict[str, Any]]:
        rows = self._db.execute("SELECT data FROM runs ORDER BY run_at DESC LIMIT ?", (limit,))
        return [json.loads(r[0]) for r in rows]
