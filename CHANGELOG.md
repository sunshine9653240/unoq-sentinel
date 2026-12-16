# Changelog

## 1.3.2 - 2026-12-16

### Fixed

- Manual `POST /api/analyze` now returns `{"ok": false, "empty": true}` when no
  event arrived in the last 45 seconds, instead of starting a placeholder
  analysis and consuming cooldown.
- A successful run that never calls the model does not consume the LLM
  cooldown. Cooldown is applied only to real model calls and failures.
- Reset while an LLM analysis is running now exposes `worker_busy` through
  `/api/state` and the dashboard keeps the analysis control disabled with a
  "收尾中" state until the invalidated worker releases the lock.
- Failed LLM calls now use exponential backoff
  (`LLM_FAILURE_BACKOFF_BASE_SEC`, default 120 seconds, capped at
  `LLM_FAILURE_BACKOFF_MAX_SEC`, default 600 seconds) instead of retrying at
  the normal cooldown. A successful analysis clears the failure state; reset
  also clears it.

### Added

- `/api/state.llm` now exposes `worker_busy`, `failure_count`, and
  `backoff_remaining_sec`. The dashboard shows the remaining backoff in its
  AI metadata.

## 1.3.1 - 2026-12-16

### Fixed

- Prevented a second scheduler or manual trigger from replacing the epoch and
  `llm_state` of an already-running LLM analysis; the in-flight report can no
  longer be silently discarded.
- Removed the `pending_llm` / `force=True` immediate rerun path that could
  bypass the 60-second cooldown and keep the CPU occupied during sustained
  attacks.
- Ensured the LLM worker lock is released and an error state is exposed if
  starting the worker thread fails.

### Changed

- The automatic-analysis cooldown now starts when an LLM analysis finishes
  rather than when it starts.
- Requests that arrive while an LLM analysis is running are not queued:
  automatic triggers are ignored and `POST /api/analyze` returns
  `{"ok": false, "busy": true}`. The dashboard disables the manual analysis
  button while a worker is running.

## 1.3.0 - 2026-12-16

### Added

- Attack analytics panel with:
  - total events, unique sources, unique ports, and observed event period;
  - a 60-minute per-minute event trend chart;
  - top 5 sources with first/last seen, distinct port count, saved-report
    count, and a recurring-source badge (source in at least two saved reports);
  - top ports with dominant service and event-type distribution;
  - LOW/MEDIUM/HIGH time distribution from 30-second level samples retained
    for 24 hours.
- `GET /api/analytics` endpoint used by the new panel.
- `level_samples` SQLite table for LOW/MEDIUM/HIGH sampling.

### Changed

- `POST /api/history/clear` now also clears the level samples used by the
  analytics panel. The clear confirmation warning was updated.

## 1.2.4 - 2026-12-16

### Added

- SQLite-backed AI incident reports. Successful analyses with at least one
  event are stored with their score composition, rule reasons, deterministic
  statistics, four-section analysis, and up to 100 newest events from the
  analysis window. The newest 200 reports are kept; the limit can be changed
  with `SENTINEL_ANALYSIS_LIMIT`.
- `GET /api/analyses` for saved report metadata and
  `GET /api/analyses/export?format=html|md&id=...` for self-contained HTML or
  Markdown report downloads.
- Dashboard **INCIDENT REPORTS** selector with **下載 HTML** and
  **下載 Markdown** buttons. Reports survive App restarts.

### Changed

- `POST /api/history/clear` now clears both stored events and saved AI reports.
  `/api/reset` still preserves both. The clear-history confirmation now warns
  about both datasets.

## 1.2.3 - 2026-12-16

### Changed

- The 8x13 LED matrix now shows a wobbling circle for LOW, a wobbling
  triangle for MEDIUM, and a wobbling X for HIGH. A dedicated animation thread
  sweeps each shape horizontally by ±2 columns at about 6 frames per second.

## 1.2.2 - 2026-12-16

### Added

- A **說明** button next to `REAL-TIME THREAT LEVEL` opens a rule-book dialog
  covering the 30-second window, every trigger threshold, the five signal
  categories, the base+bonus formula, level bands, hold timers, AI triggers,
  notification behavior, and worked examples.

## 1.2.1 - 2026-12-16

### Fixed

- Each AI analysis now clears the Arduino LLM brick's conversation memory
  before calling the model. Repeated analyses no longer accumulate previous
  prompts and exceed the model's 4096-token context window.
- LLM failures now log the real exception and expose a sanitized message in
  `/api/state` at `llm.error` (and in the dashboard fallback) instead of only
  the exception class name.

## 1.2.0 - 2026-12-16

### Added

- SQLite-backed event history with WAL mode, a 2,000-event retention limit,
  and JSON/CSV export endpoints.
- Dashboard buttons for JSON/CSV download and clearing persistent history.
- Evidence fields on honeypot events (`http_request`, `ssh_attempt`,
  `telnet_attempt`, `flood`) so large flood connections keep their protocol
  context.
- Multi-signal risk scoring: highest rule score plus 5 points for each
  additional evidence category, capped at 100.
- A four-section local-LLM analysis (摘要 / 證據 / 研判 / 建議) built from
  rule results, deterministic event statistics, and recent events.
- Automatic AI analysis after a 10-second settle period, followed by a
  deduplicated ntfy follow-up notification when HIGH analysis completes.
- One immediate HIGH notification per high episode (the previous 60-second
  repeat during an active alert hold is suppressed).
- Dashboard AI metadata and deterministic statistics display.
- Version reporting in `/api/state` and the dashboard header.

### Changed

- `/api/reset` now resets the live detection window and threat state while
  preserving stored history.
- The custom test UI now shows the actual connection and payload values used
  after backend limits are applied.
- The AI prompt explicitly treats event fields as untrusted data and asks for
  structured output.
- The AI follow-up notification uses an ASCII header title with a UTF-8
  Chinese body so it can be sent by `urllib`.

### Fixed

- Malicious HTTP paths and SSH attempts are no longer hidden when the
  connection payload exceeds the flood threshold.
- The dashboard's clear-history and reset-state actions now have separate
  behavior.
