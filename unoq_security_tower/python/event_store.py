# SPDX-FileCopyrightText: Copyright (C) 2026
# SPDX-License-Identifier: MPL-2.0
"""SQLite event history for UNO Q Sentinel.

The rule engine keeps a small in-memory deque for its time windows. This module
stores the durable history used by the dashboard and export endpoints. It keeps
at most ``retention_limit`` events, ordered by event timestamp.
"""

from __future__ import annotations

import csv
import io
import json
import os
import sqlite3
import threading
import time
from datetime import UTC, datetime
from typing import Any

DEFAULT_DB_PATH = "/app/data/sentinel_events.db"
DEFAULT_RETENTION_LIMIT = 2000

CSV_FIELDS = (
    "id",
    "iso_time",
    "ts",
    "source",
    "service",
    "event",
    "port",
    "path",
    "detail",
    "payload_bytes",
    "bytes",
    "packets",
    "pps",
    "bps",
    "syns",
    "duration",
)


def _text_or_none(value: Any) -> str | None:
    if value is None:
        return None
    return str(value)


def _csv_cell(value: Any) -> Any:
    """Flatten one event field for CSV and neutralise spreadsheet formulas."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def format_events_json(
    events: list[dict[str, Any]],
    exported_at: str | None = None,
    retention_limit: int = DEFAULT_RETENTION_LIMIT,
) -> str:
    payload = {
        "exported_at": exported_at or datetime.now(UTC).isoformat(timespec="seconds"),
        "event_count": len(events),
        "retention_limit": retention_limit,
        "events": events,
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def format_events_csv(events: list[dict[str, Any]]) -> str:
    """Return a UTF-8 CSV (with BOM) containing every stored field."""
    extra_fields: list[str] = []
    seen = set(CSV_FIELDS)
    for event in events:
        for key in event:
            if key not in seen:
                seen.add(key)
                extra_fields.append(key)
    fields = list(CSV_FIELDS) + extra_fields
    output = io.StringIO(newline="")
    writer = csv.DictWriter(
        output,
        fieldnames=fields,
        extrasaction="ignore",
        lineterminator="\r\n",
    )
    writer.writeheader()
    for event in events:
        writer.writerow({field: _csv_cell(event.get(field)) for field in fields})
    return "\ufeff" + output.getvalue()


class EventStore:
    """Thread-safe SQLite history store for Sentinel events."""

    def __init__(
        self,
        path: str = DEFAULT_DB_PATH,
        retention_limit: int = DEFAULT_RETENTION_LIMIT,
    ) -> None:
        self.path = str(path)
        self.retention_limit = max(1, int(retention_limit))
        self._lock = threading.RLock()
        self._closed = False

        directory = os.path.dirname(self.path)
        if directory:
            os.makedirs(directory, exist_ok=True)

        self._conn = sqlite3.connect(
            self.path,
            check_same_thread=False,
            timeout=5.0,
        )
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._create_schema()
        with self._lock:
            self._prune_locked()
            self._conn.commit()

    def _create_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    id TEXT NOT NULL UNIQUE,
                    ts REAL NOT NULL,
                    iso_time TEXT NOT NULL,
                    source TEXT,
                    service TEXT,
                    event TEXT,
                    port INTEGER,
                    path TEXT,
                    detail TEXT,
                    raw_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_events_ts
                    ON events(ts DESC);
                CREATE INDEX IF NOT EXISTS idx_events_source_ts
                    ON events(source, ts DESC);
                CREATE INDEX IF NOT EXISTS idx_events_event_ts
                    ON events(event, ts DESC);
                """
            )
            self._conn.commit()

    def _prune_locked(self) -> None:
        row = self._conn.execute("SELECT COUNT(*) FROM events").fetchone()
        count = int(row[0]) if row else 0
        if count <= self.retention_limit:
            return
        excess = count - self.retention_limit
        self._conn.execute(
            """
            DELETE FROM events
            WHERE seq IN (
                SELECT seq FROM events
                ORDER BY ts ASC, seq ASC
                LIMIT ?
            )
            """,
            (excess,),
        )

    def add(self, event: dict[str, Any]) -> None:
        if self._closed:
            return
        event_id = str(event.get("id") or "")
        if not event_id:
            event_id = f"{time.time_ns()}-{threading.get_ident()}"
        try:
            ts = float(event.get("ts"))
        except (TypeError, ValueError):
            ts = time.time()
        port = event.get("port")
        try:
            port = int(port) if port is not None else None
        except (TypeError, ValueError):
            port = None
        raw_json = json.dumps(event, ensure_ascii=False, separators=(",", ":"))

        with self._lock:
            if self._closed:
                return
            self._conn.execute(
                """
                INSERT OR IGNORE INTO events
                    (id, ts, iso_time, source, service, event, port, path,
                     detail, raw_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    ts,
                    str(event.get("iso_time") or ""),
                    _text_or_none(event.get("source")),
                    _text_or_none(event.get("service")),
                    _text_or_none(event.get("event")),
                    port,
                    _text_or_none(event.get("path")),
                    _text_or_none(event.get("detail")),
                    raw_json,
                ),
            )
            self._prune_locked()
            self._conn.commit()

    def count(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) FROM events").fetchone()
            return int(row[0]) if row else 0

    def recent(self, limit: int = 50) -> list[dict[str, Any]]:
        try:
            count = max(1, min(int(limit), self.retention_limit))
        except (TypeError, ValueError):
            count = min(50, self.retention_limit)
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT raw_json FROM events
                ORDER BY ts DESC, seq DESC
                LIMIT ?
                """,
                (count,),
            ).fetchall()
        events: list[dict[str, Any]] = []
        for (raw_json,) in rows:
            try:
                event = json.loads(raw_json)
            except (TypeError, ValueError):
                continue
            if isinstance(event, dict):
                events.append(event)
        return events

    def clear(self) -> int:
        with self._lock:
            cursor = self._conn.execute("DELETE FROM events")
            self._conn.commit()
            return int(cursor.rowcount or 0)

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._conn.close()
