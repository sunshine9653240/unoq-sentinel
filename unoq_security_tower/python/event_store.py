# SPDX-FileCopyrightText: Copyright (C) 2026
# SPDX-License-Identifier: MPL-2.0
"""SQLite event and AI-analysis history for UNO Q Sentinel.

The rule engine keeps a small in-memory deque for its time windows. This module
stores the durable history used by the dashboard and export endpoints. It keeps
at most ``retention_limit`` events and ``analysis_limit`` completed AI reports.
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
DEFAULT_ANALYSIS_LIMIT = 200
DEFAULT_LEVEL_SAMPLE_WINDOW_SEC = 24 * 60 * 60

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


def _int_or_none(value: Any) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _iso_from_epoch(value: Any) -> str | None:
    try:
        return datetime.fromtimestamp(float(value), UTC).isoformat(timespec="milliseconds")
    except (TypeError, ValueError, OSError):
        return None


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
        analysis_limit: int = DEFAULT_ANALYSIS_LIMIT,
        level_sample_window_sec: int = DEFAULT_LEVEL_SAMPLE_WINDOW_SEC,
    ) -> None:
        self.path = str(path)
        self.retention_limit = max(1, int(retention_limit))
        self.analysis_limit = max(1, int(analysis_limit))
        self.level_sample_window_sec = max(60, int(level_sample_window_sec))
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
            self._prune_analyses_locked()
            self._prune_level_samples_locked()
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
                CREATE TABLE IF NOT EXISTS analyses (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    created_at TEXT NOT NULL,
                    is_auto INTEGER NOT NULL DEFAULT 0,
                    context_level TEXT,
                    level TEXT,
                    score INTEGER,
                    base_score INTEGER,
                    bonus INTEGER,
                    source TEXT,
                    event_count INTEGER,
                    duration_ms INTEGER,
                    stats_json TEXT NOT NULL,
                    sections_json TEXT NOT NULL,
                    events_json TEXT NOT NULL,
                    analysis_text TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_analyses_ts
                    ON analyses(ts DESC, id DESC);
                CREATE TABLE IF NOT EXISTS level_samples (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    level TEXT NOT NULL,
                    score INTEGER
                );
                CREATE INDEX IF NOT EXISTS idx_level_samples_ts
                    ON level_samples(ts DESC);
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

    def _prune_analyses_locked(self) -> None:
        row = self._conn.execute("SELECT COUNT(*) FROM analyses").fetchone()
        count = int(row[0]) if row else 0
        if count <= self.analysis_limit:
            return
        excess = count - self.analysis_limit
        self._conn.execute(
            """
            DELETE FROM analyses
            WHERE id IN (
                SELECT id FROM analyses
                ORDER BY ts ASC, id ASC
                LIMIT ?
            )
            """,
            (excess,),
        )

    def _prune_level_samples_locked(self, now: float | None = None) -> None:
        cutoff = (time.time() if now is None else float(now)) - self.level_sample_window_sec
        self._conn.execute(
            "DELETE FROM level_samples WHERE ts < ?",
            (cutoff,),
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

    def add_analysis(self, analysis: dict[str, Any]) -> int | None:
        """Persist one completed, event-backed AI analysis and return its id."""
        if self._closed:
            return None
        try:
            ts = float(analysis.get("ts"))
        except (TypeError, ValueError):
            ts = time.time()
        created_at = _text_or_none(analysis.get("created_at")) or datetime.fromtimestamp(
            ts, UTC
        ).isoformat(timespec="milliseconds")
        stats = analysis.get("stats")
        sections = analysis.get("sections")
        raw_events = analysis.get("events")
        if not isinstance(stats, dict):
            stats = {}
        if not isinstance(sections, dict):
            sections = {}
        if not isinstance(raw_events, list):
            raw_events = []
        events = [event for event in raw_events if isinstance(event, dict)]
        stats_json = json.dumps(stats, ensure_ascii=False, separators=(",", ":"))
        sections_json = json.dumps(sections, ensure_ascii=False, separators=(",", ":"))
        events_json = json.dumps(events, ensure_ascii=False, separators=(",", ":"))
        analysis_text = str(analysis.get("text") or "")

        with self._lock:
            if self._closed:
                return None
            cursor = self._conn.execute(
                """
                INSERT INTO analyses
                    (ts, created_at, is_auto, context_level, level, score,
                     base_score, bonus, source, event_count, duration_ms,
                     stats_json, sections_json, events_json, analysis_text)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    created_at,
                    1 if analysis.get("auto") else 0,
                    _text_or_none(analysis.get("context_level")),
                    _text_or_none(analysis.get("level")),
                    _int_or_none(analysis.get("score")),
                    _int_or_none(analysis.get("base_score")),
                    _int_or_none(analysis.get("bonus")),
                    _text_or_none(analysis.get("source")),
                    _int_or_none(analysis.get("event_count")),
                    _int_or_none(analysis.get("duration_ms")),
                    stats_json,
                    sections_json,
                    events_json,
                    analysis_text,
                ),
            )
            self._prune_analyses_locked()
            self._conn.commit()
            return int(cursor.lastrowid)

    def analysis_count(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) FROM analyses").fetchone()
            return int(row[0]) if row else 0

    def recent_analyses(self, limit: int = 20) -> list[dict[str, Any]]:
        try:
            count = max(1, min(int(limit), self.analysis_limit))
        except (TypeError, ValueError):
            count = min(20, self.analysis_limit)
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id, ts, created_at, is_auto, context_level, level,
                       score, base_score, bonus, source, event_count,
                       duration_ms, stats_json, sections_json
                FROM analyses
                ORDER BY ts DESC, id DESC
                LIMIT ?
                """,
                (count,),
            ).fetchall()
        analyses: list[dict[str, Any]] = []
        for row in rows:
            (
                analysis_id,
                ts,
                created_at,
                is_auto,
                context_level,
                level,
                score,
                base_score,
                bonus,
                source,
                event_count,
                duration_ms,
                stats_json,
                sections_json,
            ) = row
            try:
                stats = json.loads(stats_json)
                sections = json.loads(sections_json)
            except (TypeError, ValueError):
                stats, sections = {}, {}
            if not isinstance(stats, dict):
                stats = {}
            if not isinstance(sections, dict):
                sections = {}
            analyses.append(
                {
                    "id": int(analysis_id),
                    "ts": ts,
                    "created_at": created_at,
                    "auto": bool(is_auto),
                    "context_level": context_level,
                    "level": level,
                    "score": score,
                    "base_score": base_score,
                    "bonus": bonus,
                    "source": source,
                    "event_count": event_count,
                    "duration_ms": duration_ms,
                    "categories": stats.get("categories") or [],
                    "ai_summary": sections.get("summary") or "",
                }
            )
        return analyses

    def get_analysis(self, analysis_id: Any) -> dict[str, Any] | None:
        try:
            wanted = int(analysis_id)
        except (TypeError, ValueError):
            return None
        with self._lock:
            row = self._conn.execute(
                """
                SELECT id, ts, created_at, is_auto, context_level, level,
                       score, base_score, bonus, source, event_count,
                       duration_ms, stats_json, sections_json, events_json,
                       analysis_text
                FROM analyses
                WHERE id = ?
                """,
                (wanted,),
            ).fetchone()
        if row is None:
            return None
        (
            stored_id,
            ts,
            created_at,
            is_auto,
            context_level,
            level,
            score,
            base_score,
            bonus,
            source,
            event_count,
            duration_ms,
            stats_json,
            sections_json,
            events_json,
            analysis_text,
        ) = row
        try:
            stats = json.loads(stats_json)
            sections = json.loads(sections_json)
            stored_events = json.loads(events_json)
        except (TypeError, ValueError):
            stats, sections, stored_events = {}, {}, []
        if not isinstance(stats, dict):
            stats = {}
        if not isinstance(sections, dict):
            sections = {}
        if not isinstance(stored_events, list):
            stored_events = []
        return {
            "id": int(stored_id),
            "ts": ts,
            "created_at": created_at,
            "auto": bool(is_auto),
            "context_level": context_level,
            "level": level,
            "score": score,
            "base_score": base_score,
            "bonus": bonus,
            "source": source,
            "event_count": event_count,
            "duration_ms": duration_ms,
            "stats": stats,
            "sections": sections,
            "events": [event for event in stored_events if isinstance(event, dict)],
            "text": analysis_text,
        }

    def latest_analysis(self) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT id FROM analyses ORDER BY ts DESC, id DESC LIMIT 1"
            ).fetchone()
        if row is None:
            return None
        return self.get_analysis(int(row[0]))

    def add_level_sample(
        self,
        level: Any,
        score: Any = None,
        ts: float | None = None,
    ) -> None:
        if self._closed:
            return
        try:
            sample_ts = time.time() if ts is None else float(ts)
        except (TypeError, ValueError):
            sample_ts = time.time()
        level_value = _text_or_none(level) or "low"
        with self._lock:
            if self._closed:
                return
            self._conn.execute(
                "INSERT INTO level_samples (ts, level, score) VALUES (?, ?, ?)",
                (sample_ts, level_value, _int_or_none(score)),
            )
            self._prune_level_samples_locked(sample_ts)
            self._conn.commit()

    def _level_distribution(
        self,
        sample_rows: list[tuple[Any, Any]],
    ) -> dict[str, Any]:
        counts = {
            str(level): int(count)
            for level, count in sample_rows
            if level is not None
        }
        total = sum(counts.values())
        levels = []
        for level in ("low", "medium", "high"):
            samples = counts.get(level, 0)
            levels.append(
                {
                    "level": level,
                    "samples": samples,
                    "pct": round(samples * 100.0 / total, 1) if total else 0.0,
                }
            )
        return {
            "window_sec": self.level_sample_window_sec,
            "sample_count": total,
            "levels": levels,
        }

    def level_sample_distribution(self, now: float | None = None) -> dict[str, Any]:
        now_value = time.time() if now is None else float(now)
        cutoff = now_value - self.level_sample_window_sec
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT level, COUNT(*)
                FROM level_samples
                WHERE ts >= ?
                GROUP BY level
                """,
                (cutoff,),
            ).fetchall()
        return self._level_distribution(rows)

    def analytics(
        self,
        now: float | None = None,
        trend_minutes: int = 60,
        top_sources: int = 5,
        top_ports: int = 8,
        top_events: int = 8,
    ) -> dict[str, Any]:
        now_value = time.time() if now is None else float(now)
        trend_minutes = max(1, min(int(trend_minutes), 1440))
        top_sources = max(1, min(int(top_sources), 50))
        top_ports = max(1, min(int(top_ports), 50))
        top_events = max(1, min(int(top_events), 50))
        window_start = (int(now_value // 60) * 60) - (trend_minutes - 1) * 60
        level_cutoff = now_value - self.level_sample_window_sec

        with self._lock:
            totals_row = self._conn.execute(
                """
                SELECT COUNT(*), COUNT(DISTINCT source), COUNT(DISTINCT port),
                       MIN(ts), MAX(ts)
                FROM events
                """
            ).fetchone()
            source_rows = self._conn.execute(
                """
                SELECT source, COUNT(*) AS count, MIN(ts), MAX(ts),
                       COUNT(DISTINCT port) AS ports
                FROM events
                WHERE source IS NOT NULL AND source != ''
                GROUP BY source
                ORDER BY count DESC, source ASC
                LIMIT ?
                """,
                (top_sources,),
            ).fetchall()
            report_rows = self._conn.execute(
                """
                SELECT source, COUNT(*)
                FROM analyses
                WHERE source IS NOT NULL AND source != ''
                GROUP BY source
                """
            ).fetchall()
            port_rows = self._conn.execute(
                """
                SELECT port, COUNT(*) AS count
                FROM events
                WHERE port IS NOT NULL
                GROUP BY port
                ORDER BY count DESC, port ASC
                LIMIT ?
                """,
                (top_ports,),
            ).fetchall()
            port_service_rows = self._conn.execute(
                """
                SELECT port, service, COUNT(*) AS count
                FROM events
                WHERE port IS NOT NULL
                GROUP BY port, service
                ORDER BY port ASC, count DESC, service ASC
                """
            ).fetchall()
            event_rows = self._conn.execute(
                """
                SELECT event, COUNT(*) AS count
                FROM events
                WHERE event IS NOT NULL AND event != ''
                GROUP BY event
                ORDER BY count DESC, event ASC
                LIMIT ?
                """,
                (top_events,),
            ).fetchall()
            trend_rows = self._conn.execute(
                """
                SELECT CAST(ts / 60 AS INTEGER) AS bucket, COUNT(*)
                FROM events
                WHERE ts >= ?
                GROUP BY bucket
                """,
                (window_start,),
            ).fetchall()
            sample_rows = self._conn.execute(
                """
                SELECT level, COUNT(*)
                FROM level_samples
                WHERE ts >= ?
                GROUP BY level
                """,
                (level_cutoff,),
            ).fetchall()

        report_counts = {str(source): int(count) for source, count in report_rows}
        service_by_port: dict[Any, str | None] = {}
        for port, service, _count in port_service_rows:
            service_by_port.setdefault(port, _text_or_none(service))

        totals = {
            "events": int(totals_row[0]) if totals_row else 0,
            "sources": int(totals_row[1]) if totals_row else 0,
            "ports": int(totals_row[2]) if totals_row else 0,
            "first_seen": _iso_from_epoch(totals_row[3]) if totals_row else None,
            "last_seen": _iso_from_epoch(totals_row[4]) if totals_row else None,
        }

        sources = []
        for source, count, first_ts, last_ts, ports in source_rows:
            report_count = report_counts.get(str(source), 0)
            sources.append(
                {
                    "source": str(source),
                    "count": int(count),
                    "first_seen": _iso_from_epoch(first_ts),
                    "last_seen": _iso_from_epoch(last_ts),
                    "ports": int(ports or 0),
                    "reports": report_count,
                    "recurring": report_count >= 2,
                }
            )

        ports = [
            {
                "port": int(port),
                "service": service_by_port.get(port),
                "count": int(count),
            }
            for port, count in port_rows
        ]
        event_types = [
            {"event": str(event), "count": int(count)}
            for event, count in event_rows
        ]

        trend_counts = {
            int(bucket) * 60: int(count)
            for bucket, count in trend_rows
            if bucket is not None
        }
        trend_points = []
        for minute in range(window_start, window_start + trend_minutes * 60, 60):
            trend_points.append(
                {
                    "ts": int(minute),
                    "count": trend_counts.get(int(minute), 0),
                }
            )

        return {
            "generated_at": _iso_from_epoch(now_value),
            "totals": totals,
            "trend": {
                "window_minutes": trend_minutes,
                "bucket_sec": 60,
                "points": trend_points,
            },
            "top_sources": sources,
            "top_ports": ports,
            "event_types": event_types,
            "levels": self._level_distribution(sample_rows),
        }

    def clear(self) -> int:
        with self._lock:
            cursor = self._conn.execute("DELETE FROM events")
            self._conn.commit()
            return int(cursor.rowcount or 0)

    def clear_analyses(self) -> int:
        with self._lock:
            cursor = self._conn.execute("DELETE FROM analyses")
            self._conn.commit()
            return int(cursor.rowcount or 0)

    def clear_level_samples(self) -> int:
        with self._lock:
            cursor = self._conn.execute("DELETE FROM level_samples")
            self._conn.commit()
            return int(cursor.rowcount or 0)

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._conn.close()
